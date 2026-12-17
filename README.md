# diskscan

面向 macOS 开发环境的磁盘扫描器。Rust 版会检查重复文件、解压目录、构建产物、缓存、应用、运行时和长期未改动的仓库，支持 JSON、历史对比与清理预演。

Windows 系统盘的扫描清理是另一个独立程序，见 [windows/README.md](windows/README.md)。

**直接执行 `diskscan` 不会清理扫描对象。** 默认保存扫描历史和查重指纹。如果需要避免这两类写入，加 `--no-history --no-cache`。扫描会调用本机的系统和开发工具，这些工具仍可能维护自己的缓存。

## 1.2 变化

- 分离 HEAD 的 worktree（发版、部署脚本常用）在提交已进入本地 main、master 或 origin/main、origin/master 时，构建产物同样进入「已合并 worktree」组。rebase、merge、cherry-pick、revert、bisect 进行中的工作区不算完成，生成计划和执行前都会复核。
- target 里另设的 Cargo 编译目录，例如 `CARGO_TARGET_DIR=target/check`，按 Cargo 写入的 CACHEDIR.TAG 识别，单独列出，归属于 target 所在的项目。
- 已合并、没有改动、一天内没有写入且没有进程在用的 worktree，另给一条 `git worktree remove` 提示，并列出会被一起删除的被忽略文件，例如 `.env`。只作提示，不进入清理计划。套在其他 worktree 里的排在前面。
- Rust 构建项显示最近编译日期。
- 终端报告中，有清理候选的部分排在前面，其余按大小排列。不能单独腾出空间的条目折叠为一行，JSON 保留完整列表。
- 安全修正：lsof 固定以 UTF-8 运行，无法还原的转义路径按整个目录在用处理；按时间判定的下载和临时文件，计划必须对应判定时的同一文件；查重只认 `~/Pictures` 照片图库的原件作为保留项。
- 估算修正：下载和缓存按独占量计算候选，有硬链接的下载文件只作提示；互为克隆的重复副本不再被隐藏。
- 「多久没动」同时参考状态变更时间。带加密头的 .dmg 不当作安装包。`--script -` 和不存在的输出目录在扫描前报错。
- 1.1 生成的清理脚本请重新生成。

## 1.1 使用要点

- 日常运行 `diskscan --quick`，检查系统、Docker、AI、备份和应用残留。可用 `--skip` 排除模块，不能同时使用 `--only`。快速模式不遍历整个家目录，不执行查重或构建扫描。
- `diskscan --only build,xcode --projects ~/Projects --explain --diff` 显示项目构建汇总、路径和占用进程。进程名和 PID 来自本机可见的打开文件，最多展示五项。蓝色表示正在使用。
- `--diff` 优先读扫描模块、查重根目录、项目目录、通用阈值和闲置天数一致的记录。缺少可比记录时不计算项目增量。项目汇总只统计报告列出的构建项和项目内的 Xcode 产物，分配量与候选估算分别显示。历史 JSON 新增 project_totals 和 comparison。旧记录仍可作为磁盘可用空间基线。
- 1.0 的清理脚本需要重新生成。新版只接受第 2 版计划。工作区提交必须进入本地 main、master 或本地记录的 origin/main、origin/master。不会联网更新分支。分支、提交、主分支包含关系、工作区状态和进程占用在生成计划和执行预演时都会复核，执行移动前也会复核。任一工作区不合格就跳过该组。未提交改动和工作区内的当前工作目录会阻止该工作区进入已合并组。
- Cargo 交叉编译识别仅涵盖列入白名单的目标平台，仅选择含 .fingerprint 和 deps 的 debug 或 release 子目录。保留 target 和平台根目录。

### 新增只读模块

| 命令 | 范围及限制 |
|---|---|
| diskscan --only system | 查询系统卷和数据卷的 APFS 快照、安装器、更新暂存和迁移目录。查询失败标为未知。 |
| diskscan --only docker | 统计 Docker Desktop 默认路径中的虚拟磁盘分配量、配置和辅助服务。仅在当前用户的默认本地套接字存在时读取引擎汇总。不会启动 Docker 或访问远程上下文。 |
| diskscan --only xcode | 检查运行时、模拟器、当前和其他系统构建的 dyld 缓存、设备支持、归档、项目索引和测试结果。与 build、apps、cache 同时扫描时优先由 xcode 展示对应内容。 |
| diskscan --only ai | 检查常见模型目录和工具运行环境，未覆盖自定义存储位置。 |
| diskscan --only backup | 检查主目录、桌面、下载及文稿第一层的备份命名和数据库文件，以及 MobileSync 目录。按名称推断，不验证可恢复性。 |
| diskscan --only residue | 检查用户与常见全局 bin 目录的断链以及指向缺失程序的 LaunchAgent 和 LaunchDaemon。卷未挂载也可能造成误报。 |

## 常用命令

```bash
diskscan --profile
diskscan --only cache,tmp -v
diskscan --only build,projects --projects ~/Projects
diskscan --only dup,archive --roots ~/Downloads ~/Desktop
diskscan --skip dup,cover --top 20
diskscan --only cover --cover-min-gb 2
diskscan --only dup --roots ~/Downloads --json - --no-history --no-cache
diskscan --help
```

`--roots` 只控制查重和归档核对。`--projects` 只控制项目索引。要限定扫描范围，请同时指定 `--only`。对账会统计家目录、/Applications、/Library、/opt、/usr/local、/private/var 与 /Users/Shared。各模块会跳过无法访问的项目。权限不足时报告可能偏小。

## 清理与复核

```bash
diskscan --only cache,build,tmp --script ~/cleanup.sh --json ~/scan.json -v
bash ~/cleanup.sh --dry-run
```

先看预演输出。决定移动时，运行 `bash ~/cleanup.sh` 并在终端逐项确认。输出文件已存在时命令会停止，避免覆盖其他脚本或报告。脚本保存了本机程序的绝对路径和清理条件，移动程序或升级后建议重新扫描。不要执行来自其他人的清理脚本。

| 标记 | 含义 |
|---|---|
| 🟢 可复核缓存 | 仅限指定路径的 npm 下载缓存、pip、Yarn、Go 编译缓存及 node-gyp 头文件。运行脚本时加 `--yes` 才会自动处理通过复核的项目。 |
| 🟡 需要确认 | 有计划的项目仍须用户确认。需要在应用或包管理器中管理的内容只显示建议。 |
| ⚪ 仅提示 | 不进入脚本，例如正在使用、未能核实或受保护的项目。 |

- 计划有效期为 24 小时。执行时核对用户、路径、设备、inode、修改时间、状态变更时间、目录成员、占用情况和适用规则。文件发生变化或检查失败会跳过，并返回非零状态。
- 重复文件保留至少一份个人副本，照片图库原件可作为保留项。执行清理时重新计算内容摘要，跳过指纹缓存。压缩包重新逐个核对普通文件。不能完整匹配的归档只作提示。
- 同一目标、父子目标以及与保留路径冲突的操作不会一起执行。操作前会列出每个目标。任一组可能部分完成，请检查逐项结果。
- 清理只移动到同卷的 `~/.Trash`，不覆盖同名项目，不执行永久删除，不使用 sudo。**清空废纸篓后才可能释放相应空间。** 需要恢复时从废纸篓移回原路径。跨卷移动、废纸篓不可访问或权限不符时停止该项。
- 旧版生成的脚本不包含新版复核逻辑。请重新生成。以前的 `--yes` 范围更广。

## 扫描范围

| 模块 | 内容 |
|---|---|
| `dup` | 按文件大小分组，排除硬链接，识别 APFS 同一数据流，比较头尾与完整 SHA-256。限制移动范围，保护项目、应用、数据库和媒体库。 |
| `archive` | 核对同名目录中的 ZIP、tar 及常见压缩格式，也尝试系统支持的 7z、RAR。拒绝路径越界、加密、链接、特殊成员和多对一匹配。单个包最大 8 GiB，普通成员合计最大 16 GiB，最多约 10 万个成员，设有 45 秒核对时间限制。 |
| `build` | Rust、前端、CMake、Gradle、Python、Rails、Xcode、CocoaPods 等。包含 Git 登记的附属 worktree 和 target 里另设的 Cargo 编译目录，只建议移动识别出的 Cargo 子目录，始终保留 target 根目录。已合并的 worktree 本身只给出 Git 移除提示。 |
| `cache` | npm、pip、uv、bun、pnpm、Yarn、Go、Cargo、Homebrew、conda、Playwright、Xcode、部分模型缓存及其他大型缓存。 |
| `tmp` | 当前用户的 macOS 临时目录。检查最近改动与进程占用，按来源分组。 |
| `apps` | 应用版本、代码签名副本、可能的残留、大型数据、Chrome 网站存储、长期未用应用、模拟器设备与运行时。 |
| `runtime` | nvm、rbenv、pyenv、rustup、Homebrew、npm 全局包、Go 工具链、Claude Code 和 conda 引用。 |
| `projects` | 查找长期未改动的 Git 仓库，检查本地变更、忽略文件、未推送提交、stash 和附属 worktree。不会联网验证远端，也不会生成整仓删除操作。 |
| `jobs` | 已结束的 Claude 后台任务临时目录及需核实的后台进程。进程仅提示，不生成 kill 操作。 |
| `downloads` | 安装包、下载和桌面中的应用与旧大文件，文稿、音乐、影片中的大文件。 |
| `cover` | 汇总目录占用、已归类空间和未归类的大目录。已归类包含仅提示项。 |

## 参数与数据

| 参数 | 默认行为 |
|---|---|
| `--only`、`--skip` | 默认全部，多个名称用逗号分隔。未知名称直接报错。 |
| `--min-mb`、`--min-dup-mb`、`--min-archive-mb` | 通用阈值 20 MiB，查重及归档各 5 MiB。缓存、模拟器及个人大文件另有专门阈值。 |
| `--dormant-days`、`--tmp-days`、`--app-unused-days` | 分别为 365、7、180 天。 |
| `--cover-min-gb`、`--top` | 未归类阈值 1 GiB，终端每节最多 12 项。JSON 及清理计划保留完整候选列表，对账中的未归类明细也受 top 限制。 |
| `--threads` | 默认 3，可设为 1 到 16，控制目录预读和并行查重。 |
| `--profile`、`-q`、`-v` | 输出阶段耗时及读入量、隐藏进度、展开路径与建议。 |
| `--full`、`--no-cache` | 忽略已有指纹并更新，或彻底禁用指纹缓存。每次仍遍历目录获取最新元数据。 |
| `--no-history` | 不保存本次历史，仍可对比旧记录。 |
| `--json FILE`、`--script FILE` | 导出 JSON 或可复核的清理脚本。使用 `--json -` 时标准输出只含 JSON。 |

历史记录保存在 `~/.cache/diskscan/history/`，兼容 Python 版，保留最近 60 份。指纹保存在 `~/.cache/diskscan/hashes-v1.sqlite3`。指纹键包含设备号、inode、长度和纳秒级 mtime、ctime。历史、导出的 JSON 和脚本包含本机路径，分享前请脱敏。

JSON 保留 `findings`、`disk`、`tree`、`coverage` 等字段，并新增 `metrics`、`warnings` 和 `action`。仅 `action.targets` 是候选移动目标，`paths` 还可能包含保留副本。`command` 是给人看的操作提示，禁止将其直接传给 shell。

报告容量使用二进制单位。按需显示逻辑大小、分配空间与系统报告的独占字节。无法识别独占量时会使用分配量估算。多个文件一起移动时的共享块、快照、硬链接及应用后台写入都会影响最终释放量。

## 构建和安装

macOS 上需要 Rust 1.93 或更高版本，以及 Xcode 命令行工具。主程序使用系统 libarchive 和 SQLite，无需 Python。缺少 Git、rg、开发工具或进程查询权限时，相关判断可能降级。

```bash
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
bash install.sh
diskscan --version
```

已缓存依赖时可用 `bash install.sh --offline`。安装脚本将发布程序复制到项目内 `dist/diskscan`，并更新 `~/bin/diskscan` 的符号链接。它会保留无关的同名文件。清理 Cargo 的 target 目录不会影响已安装的程序。

安全规则、性能测试与已知限制见 [审查与迁移记录](REVIEW.md)。
