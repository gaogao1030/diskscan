# diskscan（Windows 版）

扫描系统盘（一般是 C 盘）的占用，找出可以清理的文件，生成清理计划，复核后再清理。和 macOS 版是两个独立程序，思路相同：先只读扫描，清理前逐项复核。

**直接运行 `diskscan` 只读扫描，不改动任何文件。**

## 用法

```powershell
diskscan                                  # 扫描并显示报告
diskscan -v                               # 同时显示路径和建议
diskscan --plan plan.json                 # 扫描并写出清理计划
diskscan --apply plan.json --dry-run      # 只复核计划，不做改动
diskscan --apply plan.json                # 逐项确认后清理
diskscan --apply plan.json --yes          # 只自动处理「可直接清理」的项目
diskscan --only temp,cache --min-mb 50    # 只看部分内容
diskscan --skip cover                     # 跳过全盘统计，很快出结果
```

全盘统计（`cover`）要把系统盘每个目录读一遍，其余部分通常几秒就完成。在 GitHub Actions 的 Windows 机器上（约 160 GiB、装满开发工具的慢速云盘）实测要 7 到 26 分钟；普通电脑的本地固态硬盘会快得多，第二次扫描也会因为系统缓存而变快。加 `-v` 可以看到各部分耗时。

Windows 临时文件夹、系统转储、Windows 更新缓存等位置需要管理员身份才能读取。要完整检查，在「以管理员身份运行」的终端里执行。

## 检查什么、怎么处理

| 部分 | 内容 | 处理 |
|---|---|---|
| `temp` | 用户临时文件夹、`C:\Windows\Temp` 里超过 7 天没改动的项目 | 🟢 直接删除，`--yes` 会自动处理 |
| `crash` | 应用崩溃转储、系统小型转储、内核实时转储、`MEMORY.DMP`、Windows 错误报告，超过 7 天的 | 🟢 直接删除 |
| `cache` | npm、pip、uv、Yarn、Go、NuGet、Gradle、Playwright、Electron 等开发缓存；Chrome、Edge、Brave、Firefox 浏览器缓存；VS Code、Slack、Discord、Teams 缓存；DirectX、NVIDIA 着色器缓存 | 🟡 确认后清空目录内容，保留目录本身。相关程序在运行时跳过 |
| `build` | 项目里的 Rust `target`、`node_modules`、`.next` 等前端缓存、.NET `bin/obj`、Gradle、CMake、Maven 输出和 Python 虚拟环境，14 天没有构建且未被 Git 跟踪的 | 🟡 确认后删除，下次构建会重新生成 |
| `downloads` | 下载目录里 30 天前的安装包（exe、msi、msix、iso 等）和半年没动过的 200 MiB 以上大文件 | 🟡 确认后**移到回收站** |
| `system` | Windows 更新缓存、传递优化、以前的 Windows 安装、WinSxS、休眠文件、分页文件、回收站、WSL 和 Docker 虚拟磁盘 | ⚪ 只提示，给出系统自带的清理方法 |
| `cover` | 系统盘根目录各文件夹大小，以及上面没有覆盖到的大目录 | ⚪ 只统计 |

pnpm 存储、Cargo 注册表、Maven 本地仓库、Rust 工具链和 conda 包缓存里可能有无法重新下载的内容，只提示对应工具自带的清理命令。

## 安全规则

- 不跟随任何链接（符号链接、目录联接 junction），只删链接本身，不删链接指向的内容。OneDrive 等云端占位文件不读取、不计入。
- 按时间判定的项目（临时文件、转储、构建产物、下载）在判定时记录文件指纹。执行时指纹不一致就跳过，避免删掉判定之后才出现的新文件。
- 执行前每个目标都重新按规则复核：是否仍在允许的位置、路径上有没有链接、相关程序是否在运行、构建产物是否被 Git 跟踪。
- 清理计划 24 小时内有效，只能由生成它的用户在同一台电脑上执行；系统目录变了也会拒绝。
- 构建产物不在 `C:\Windows`、`Program Files`、`ProgramData` 和 `%LOCALAPPDATA%\Programs` 里找；没有锁文件的 `node_modules`（例如全局安装的工具）不算项目。
- 下载目录的文件移到回收站。文件太大、回收站放不下时，Windows 会先弹窗询问，不会直接永久删除。
- 报告和计划只写新文件，不覆盖已有文件。

## 下载和编译

正式版本在仓库的 [Releases](https://github.com/gaogao1030/diskscan/releases) 页面，标题是「Windows 版 x.y.z」，直接下载 `diskscan.exe` 即可，不用登录。程序没有代码签名，第一次运行时 SmartScreen 可能提示「未知发布者」，点「更多信息 → 仍要运行」。附带的 `SHA256SUMS.txt` 可用来核对下载的文件：

```powershell
Get-FileHash .\diskscan.exe -Algorithm SHA256
```

每次推送 `windows/` 下的改动，GitHub Actions 都会在 Windows 机器上运行测试、编译，并在那台机器上只读扫描、预演清理计划。那次运行编出的 `diskscan.exe` 在运行记录的 Artifacts 里，需要登录 GitHub 才能下载，保留 90 天。

发布新版本：把 `windows/Cargo.toml` 的 `version` 改成新版本号并提交，再推送同名标签，GitHub Actions 会测试、编译并创建 Release。

```sh
git tag windows-v0.1.1 && git push origin windows-v0.1.1
```

自己编译需要 Rust 1.88 或更高版本：

```powershell
cd windows
cargo test --locked
cargo build --locked --release
.\target\release\diskscan.exe --version
```

## 已知限制

- 目录大小按文件长度统计。WinSxS 等目录大量使用硬链接，NTFS 压缩文件实际占用更小，统计会偏大。
- Windows 没有像 macOS lsof 那样的全盘打开文件列表。正在被使用的文件删除会失败，计入失败数后跳过；缓存类按相关程序是否运行判断。
- 下载目录按 `%USERPROFILE%\Downloads` 查找，改过下载位置的不会检查。
- 日期按 UTC 显示。
