# Homebrew 分发（维护者指南）

[English](README.md) | 简体中文

项目计划采用 `zhongkechen/homebrew-tap`（#93、#94），本仓库不直接发布该
tap。仅接受已发布的 **稳定版** `vX.Y.Z`；Alpha、Beta、RC 仍使用
[README 中的直接安装渠道](../../README.zh-CN.md#安装)。项目 tap 接受现有的 ad-hoc 签名应用，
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

稳定版的 macOS 发布工作流附加最终 DMG 与校验文件后，
[Homebrew 工作流](../../.github/workflows/homebrew.yml) 生成只读更新产物。它会拒绝
预发布、缺失或不完整下载、SHA-256 不匹配、源码与标签或锁文件版本不一致、
资源缺失、应用代码签名无效或测试失败的情况。源码 SHA-256 独立计算自
固定版本标签的 GitHub 源码压缩包，不使用 DMG 的摘要；已固定标签的源码压缩包
不得变更。macOS runner 校验 DMG 镜像完整性、应用代码签名（ad-hoc 或
Developer ID）、应用标识、版本、架构、最低系统版本和内置 CLI 版本；macOS 和 Linux
执行样式检查、在线审计及 formula 构建和测试。Cask 审计只排除官方 tap 的
Gatekeeper 签名审计（`--except=signing`），仍强制校验应用代码签名。
macOS 任务同时安装两个软件包，校验安装后的应用代码签名及独立 CLI，
再卸载 cask 检查独立 CLI；不会启动带隔离属性的应用代码或修改 Gatekeeper 设置。
所有检查期间不修改 tap。

创建并初始化公开 tap 后，在本仓库配置 `homebrew-tap` environment（建议要求
维护者审批），设置只允许该 tap 的 contents 与 pull-request 写入权限的
细粒度 `HOMEBREW_TAP_TOKEN` secret。不应设置可访问无关仓库的令牌。发布
触发的工作流不会使用该 secret。

需要提出更新时，维护者从 `master` 手动运行 **Prepare stable Homebrew tap update**，
填入已发布的稳定版本标签并选择 `propose=true`。工作流重新验证，随后在已有 tap
中提出以版本命名的分支 PR，拒绝降级、无法识别的版本以及对相同已固定版本
的修改。不会自动创建 tap、强推或合并 PR。若分支已推送但创建 PR 失败，
请先检查该分支。无 tap 凭据时，等待两个平台的任务均通过，下载验证后的产物，
以普通 tap PR 提交两份定义。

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

稳定版流水线还会在可用的 launchd/systemd 用户服务管理器上测试实际
formula 服务生命周期：安装不自动启动、启动、重启、停止、卸载重装，并验证
临时共享、设备身份和修改后的配置仍保留。Cask 则会在保留 formula 的情况下
安装、卸载、重装。若 CI runner 未提供可用的用户服务管理器，将明确提示跳过，
仍需人工验收。测试仅限临时 CI runner，不能代替两版实际升级与交互式 Gatekeeper 验收。

## 真实平台剩余验收

tap 已创建且符合条件的稳定版发布后，使用新账号和临时状态数据进行测试，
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

完成 #93、#94 仍须通过这些真实平台及发布生命周期验收，不得将当前预发布版
当作稳定包发布。
