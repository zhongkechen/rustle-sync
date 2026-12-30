# Homebrew 分发（维护者指南）

[English](README.md) | 简体中文

[项目 tap](https://github.com/zhongkechen/homebrew-tap) 自 `v0.6.0` 起分发已验证的稳定版
（相关验收跟踪见 #93、#94）。仅接受已发布的 **稳定版** `vX.Y.Z`。
Alpha、Beta、RC 仍使用
[安装指南中的直接安装渠道](../../docs/installation.zh-CN.md)。项目 tap 接受现有的 ad-hoc 签名应用，
Developer ID 签名及 Apple 公证（#85）为可选项，不是两个软件包的发布前提。
本 tap 不是 Homebrew 官方 cask 仓库。不得关闭 Gatekeeper、自动移除隔离属性
或使用未校验的 DMG。ad-hoc 签名只提供完整性校验，不能证明开发者身份。

两个 `.rb.in` 文件是模板，**不能直接安装**。准备好的 tap 中包含：

- `Casks/rustle-sync.rb`：Apple Silicon 应用，要求 macOS 11.0 或更新版本；
  升级和卸载时请求退出应用，不添加 CLI 链接，不删除用户状态。
- `Formula/rustle-sync-cli.rb`：供 Apple Silicon macOS 和 Linux 使用的 Rust
  CLI 源码构建包，安装可执行文件 `rustle-sync`；使用 Cargo 锁定依赖与
  Homebrew OpenSSL。可选后台服务拥有独立状态目录。

## 准备与提出更新

[Release 工作流](../../.github/workflows/release.yml) 为稳定版附加最终 DMG 与校验文件后，生成并验证更新产物，待双平台检查全部通过后自动提交 tap 更新 PR。它会拒绝
预发布、缺失或不完整下载、SHA-256 不匹配、源码与标签或锁文件版本不一致、
资源缺失、应用代码签名无效或测试失败的情况。源码 SHA-256 独立计算自
固定版本标签的 GitHub 源码压缩包，不使用 DMG 的摘要；已固定标签的源码压缩包
不得变更。macOS runner 校验 DMG 镜像完整性、应用代码签名（ad-hoc 或
Developer ID）、应用标识、版本、架构、最低系统版本和内置 CLI 版本；macOS 和 Linux
执行样式检查、在线审计及 formula 构建和测试。Cask 审计只排除官方 tap 的
Gatekeeper 签名审计（`--except=signing`），仍强制校验应用代码签名。

稳定版发布的 macOS 验证使用安装了 Homebrew 和 GitHub CLI 的隔离自建 Apple Silicon Mac，
Linux 验证和提交 tap PR 使用 GitHub 托管 Ubuntu 机器。
发布 Mac 上不能有已安装的 Rustle Sync、服务文件、配置、数据或现有的
`rustle-ci/packaging` tap。任务在安装前锁定 Homebrew 前缀，结束后清理测试环境。
若任务中断或清理失败，复用该机器前请检查安装状态和 `$(brew --prefix)/var/.rustle-sync-release` 锁文件。

首次安装后检查状态目录
和默认配置，再使用需要认证的回环接口和关闭发现功能的临时共享。若有可用的
launchd 或 systemd 用户服务管理器，则确认安装不会自动注册服务，启动后
验证重启会更换进程 PID，停止后验证服务已注销且监听端口已关闭。若无可用的
用户服务管理器，任务会发出警告并直接运行已安装的守护进程，此时仍需人工
验证 `brew services`。

两种情况下都会卸载并重新编译安装 formula，检查命令行程序版本、设备身份、
修改过的配置、共享注册和文件内容。macOS 在此期间保留 cask，安装和重装
cask 时都验证应用签名、版本及两个可执行文件，每次卸载后都检查独立 CLI。
工作流不会启动带隔离属性的应用代码或修改 Gatekeeper 设置。macOS 和 Linux 验证期间均不修改 tap。

在本仓库中配置 `homebrew-tap` 环境（如希望开 PR 前再做人工确认，可为该环境设置审批人）。
细粒度密钥 `HOMEBREW_TAP_TOKEN` 应仅授权该 tap 的 Contents 和 Pull requests 读写权限，
仅在双平台验证均通过后由 [Release 工作流](../../.github/workflows/release.yml) 中的 Ubuntu
`homebrew-propose` 任务使用。

`homebrew-propose` 运行时，会在已有 tap 中提出以版本命名的分支 PR，拒绝降级、无法识别的版本
以及对相同已固定版本的修改。不会自动创建 tap、强推或合并 PR。如因临时故障中断，
可在 Release 工作流中重跑失败任务；若分支已推送但创建 PR 失败，请先检查该分支。
无 tap 凭据时，或已打标签后需临时补修模板而不想发布新版本时，可下载验证后的产物
或按下方本地命令校验后，以普通 tap PR 提交两份定义。

本地验证已下载文件（输出目录必须不存在）：

```sh
python3 packaging/homebrew/prepare_tap.py --tag vX.Y.Z \
  --release-json /path/to/downloads/release.json \
  --downloads /path/to/downloads --output /path/to/new-output
bash packaging/homebrew/verify_dmg.sh /path/to/downloads/rustle-sync-X.Y.Z-macos-arm64.dmg X.Y.Z
python3 -m unittest discover -s packaging/homebrew -p 'test_*.py'
```

第一个命令需要 `gh api repos/zhongkechen/rustle-sync/releases/tags/vX.Y.Z` 提供的
发布 JSON、对应 DMG 和已发布校验文件，以及名为 `vX.Y.Z.tar.gz` 的固定标签源码
压缩包。仅 Python 校验不足以确认 DMG 可信；第二个命令要求 Apple Silicon
macOS。请将示例替换为已发布的实际稳定版本。

## 真实平台剩余验收

tap 收录符合条件的稳定版后，使用新账号和临时状态数据进行测试，
macOS 保持正常安全保护：

- 执行 `brew style` 与 `brew audit --cask --online --except=signing`，在 Apple Silicon
  上以完整包名安装 cask、启动菜单栏应用、确认内置守护进程与 Web UI；验证不支持架构
  被拒绝。如首次启动被 Gatekeeper 拦截，确认下载来源及发布校验和，
  仅在信任版本的情况下通过「隐私与安全性」的「仍要打开」单独授权该应用。
  不得全局关闭 Gatekeeper。参见 [Apple 官方说明](https://support.apple.com/zh-cn/102445)。
- 在 Linux 和 Apple Silicon macOS 执行 `brew audit --formula --online` 与
  `brew test`。验证安装不会自动启动后台服务，并分别通过 launchd、systemd
  验证启动、停止、重启。
- 使用两个符合条件的发布版本验证升级后的设备身份及测试同步文件保留情况。
  退出应用（永久卸载前关闭登录时启动），停止独立服务，卸载并重新安装两者；
  确认应用管理的守护进程已停止、设备身份及同步文件保留，且卸载任一软件包
  不影响另一软件包。不得使用真实用户状态卷测试。
- 参考 [Homebrew tap 指南](https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap)、
  [formula](https://docs.brew.sh/Formula-Cookbook)、
  [cask](https://docs.brew.sh/Cask-Cookbook) 规则维护独立审查的 tap。

完成 #93、#94 仍须通过这些真实平台及发布生命周期验收，不得将任何预发布版
当作稳定包发布。
