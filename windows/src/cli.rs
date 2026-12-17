use crate::MB;
use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeSet, iter::Peekable, path::PathBuf, vec::IntoIter};

pub const SECTIONS: [(&str, &str); 7] = [
    ("temp", "临时文件"),
    ("crash", "崩溃转储与错误报告"),
    ("cache", "浏览器、应用与开发缓存"),
    ("build", "构建产物"),
    ("downloads", "下载与个人大文件"),
    ("system", "系统组件与更新"),
    ("cover", "占用概览"),
];

pub const HELP: &str = r#"diskscan（Windows 版）—— 扫描系统盘占用，生成可复核的清理计划

用法
  diskscan [选项]                          只读扫描并显示报告
  diskscan --plan 计划.json                扫描并写出清理计划
  diskscan --apply 计划.json --dry-run     只复核计划，不做任何改动
  diskscan --apply 计划.json               逐项确认后清理
  diskscan --apply 计划.json --yes         只自动处理「可直接清理」的项目

扫描范围
  --only 部分,...     只扫描指定部分
  --skip 部分,...     跳过指定部分
                      部分：temp crash cache build downloads system cover
  --projects 目录...  查找构建产物的目录，默认是用户目录和系统盘根下的非系统目录

阈值
  --min-mb N          报告和清理的最小大小，默认 20 MiB
  --temp-days N       临时文件、崩溃转储至少多少天没改动，默认 7
  --build-days N      构建产物至少多少天没写入，默认 14

输出
  --json 文件         导出 JSON，用 - 时标准输出只含 JSON
  --top N             每部分最多显示几项，默认 12
  -v, --verbose       显示路径和建议
  -q, --quiet         不显示进度
  -V, --version       版本号
  -h, --help          使用说明

清理规则
  临时文件、崩溃转储、缓存和构建产物直接删除，下载目录里的文件移到回收站。
  系统组件、Windows 更新和休眠文件只给出系统自带的清理方法，不直接处理。
  执行前逐项复核：路径范围、文件是否变化、相关程序是否在运行；不通过的跳过。
"#;

#[derive(Debug, Clone, PartialEq)]
pub enum Mode {
    Scan,
    Apply(PathBuf),
    Help,
    Version,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub mode: Mode,
    pub sections: BTreeSet<String>,
    pub projects: Vec<PathBuf>,
    pub min: u64,
    pub temp_days: i64,
    pub build_days: i64,
    pub top: usize,
    pub verbose: bool,
    pub quiet: bool,
    pub json: Option<PathBuf>,
    pub plan: Option<PathBuf>,
    pub dry_run: bool,
    pub yes: bool,
}

fn list(v: &str) -> Result<BTreeSet<String>> {
    let set: BTreeSet<String> = v
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    for s in &set {
        ensure!(
            SECTIONS.iter().any(|(k, _)| k == s),
            "未知部分 {s}，可选 temp crash cache build downloads system cover"
        );
    }
    ensure!(!set.is_empty(), "请至少指定一个部分");
    Ok(set)
}
fn take(
    it: &mut Peekable<IntoIter<String>>,
    inline: &mut Option<String>,
    flag: &str,
) -> Result<String> {
    if let Some(v) = inline.take() {
        return Ok(v);
    }
    it.next().with_context(|| format!("{flag} 需要参数"))
}

impl Options {
    pub fn wants(&self, k: &str) -> bool {
        self.sections.contains(k)
    }
    pub fn parse(args: Vec<String>) -> Result<Self> {
        let mut o = Self {
            mode: Mode::Scan,
            sections: SECTIONS.iter().map(|s| s.0.to_owned()).collect(),
            projects: vec![],
            min: 20 * MB,
            temp_days: 7,
            build_days: 14,
            top: 12,
            verbose: false,
            quiet: false,
            json: None,
            plan: None,
            dry_run: false,
            yes: false,
        };
        let (mut only, mut skip) = (None, None);
        let mut it = args.into_iter().peekable();
        while let Some(a) = it.next() {
            let (flag, mut inline) = match a.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f.to_owned(), Some(v.to_owned())),
                _ => (a.clone(), None),
            };
            let f = flag.as_str();
            match f {
                "--only" => only = Some(list(&take(&mut it, &mut inline, f)?)?),
                "--skip" => skip = Some(list(&take(&mut it, &mut inline, f)?)?),
                "--projects" => {
                    o.projects.push(take(&mut it, &mut inline, f)?.into());
                    while it.peek().is_some_and(|n| !n.starts_with('-')) {
                        o.projects.push(it.next().unwrap().into())
                    }
                }
                "--min-mb" => {
                    let v: f64 = take(&mut it, &mut inline, f)?
                        .parse()
                        .context("--min-mb 需要数字")?;
                    ensure!(v.is_finite() && v >= 0., "--min-mb 不能为负");
                    o.min = (v * MB as f64) as u64
                }
                "--temp-days" | "--build-days" => {
                    let v: i64 = take(&mut it, &mut inline, f)?
                        .parse()
                        .with_context(|| format!("{f} 需要整数"))?;
                    ensure!(v >= 0, "{f} 不能为负");
                    if f == "--temp-days" {
                        o.temp_days = v
                    } else {
                        o.build_days = v
                    }
                }
                "--top" => {
                    o.top = take(&mut it, &mut inline, f)?
                        .parse()
                        .context("--top 需要整数")?
                }
                "--json" => o.json = Some(take(&mut it, &mut inline, f)?.into()),
                "--plan" => o.plan = Some(take(&mut it, &mut inline, f)?.into()),
                "--apply" => o.mode = Mode::Apply(take(&mut it, &mut inline, f)?.into()),
                _ if inline.is_some() => bail!("{f} 不接受参数"),
                "--dry-run" => o.dry_run = true,
                "--yes" => o.yes = true,
                "-v" | "--verbose" => o.verbose = true,
                "-q" | "--quiet" => o.quiet = true,
                "-h" | "--help" => o.mode = Mode::Help,
                "-V" | "--version" => o.mode = Mode::Version,
                _ => bail!("未知选项 {a}，用 --help 查看用法"),
            }
            ensure!(inline.is_none(), "{f} 不接受参数");
        }
        ensure!(
            only.is_none() || skip.is_none(),
            "--only 和 --skip 不能同时使用"
        );
        if let Some(s) = only {
            o.sections = s
        }
        if let Some(s) = skip {
            o.sections.retain(|k| !s.contains(k));
            ensure!(!o.sections.is_empty(), "跳过后没有可扫描的部分");
        }
        let applying = matches!(o.mode, Mode::Apply(_));
        ensure!(
            applying || (!o.dry_run && !o.yes),
            "--dry-run 和 --yes 只能和 --apply 一起用"
        );
        ensure!(!(o.dry_run && o.yes), "--dry-run 和 --yes 不能同时使用");
        ensure!(
            o.plan.as_deref() != Some(std::path::Path::new("-")),
            "--plan 需要文件路径"
        );
        Ok(o)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(s: &str) -> Result<Options> {
        Options::parse(s.split_whitespace().map(String::from).collect())
    }
    #[test]
    fn rejects_bad_input() {
        for s in [
            "--only foo",
            "--only temp --skip cache",
            "--min-mb -1",
            "--yes",
            "--apply p --dry-run --yes",
            "--plan -",
            "--yes=1 --apply p",
            "--top",
            "--bogus",
        ] {
            assert!(parse(s).is_err(), "{s}");
        }
    }
    #[test]
    fn reads_options() {
        let o = parse("--only=temp,build --projects a b --min-mb 0.5 -v").unwrap();
        assert!(o.wants("temp") && o.wants("build") && !o.wants("cover"));
        assert_eq!(o.projects, [PathBuf::from("a"), PathBuf::from("b")]);
        assert_eq!(o.min, MB / 2);
        assert!(o.verbose);
        let a = parse("--apply plan.json --dry-run").unwrap();
        assert_eq!(a.mode, Mode::Apply("plan.json".into()));
    }
}
