# 安装与运行模式

[English](installation.md) | 简体中文

本文介绍全部安装渠道与基本运行模式。最快体验路径（Docker 与 macOS Apple Silicon 的 Homebrew 安装）请参见 [README 快速开始](../README.zh-CN.md#快速开始)。

从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 选择已发布的版本，各安装渠道应使用相同的发布版本。以下命令以 `v0.6.1` 为例，请替换为实际发布的版本，并仅使用该版本已提供的安装包和镜像。

> 稳定版 `v0.6.1` 支持 Linux（`x86_64` 与 `aarch64`）及 Apple Silicon macOS（`arm64`）。同步重要数据前请先备份；在不同实现之间测试切换时请使用独立状态卷。实验性功能和预发布版不代表稳定版本兼容承诺。

## 安装渠道

### Linux 独立二进制

从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 下载匹配架构的 `rustle-sync-<版本>-linux-x86_64.tar.gz` 或 `rustle-sync-<版本>-linux-aarch64.tar.gz` 及其 `.sha256` 文件，放在同一目录。无需另装 Rust、OpenSSL 或 SQLite，Web UI 也已内置。支持基线为 glibc 2.35、Linux 内核 5.15 或以上（Ubuntu 22.04+、Debian 12+）；不支持 musl 或 RHEL/Rocky 9 的 glibc 2.34。

```sh
version=0.6.1
arch=$(uname -m)  # x86_64 或 aarch64
archive="rustle-sync-$version-linux-$arch.tar.gz"
sha256sum -c "$archive.sha256" &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 0755 "${archive%.tar.gz}/rustle-sync" "$HOME/.local/bin/rustle-sync" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rustle-sync --version
```

请将 `$HOME/.local/bin` 加入 shell 的 `PATH`。随包提供非 root systemd 服务示例，参见[守护进程部署](rustle-sync-daemon.zh-CN.md#linux-独立二进制与-systemd)。

### macOS 应用（仅支持 M 系列处理器）

如果所选版本提供 Apple Silicon 安装包，从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 下载 `rustle-sync-<版本>-macos-arm64.dmg` 及其 `.sha256` 文件。在下载目录校验后再打开 DMG：

```sh
shasum -a 256 -c rustle-sync-0.6.1-macos-arm64.dmg.sha256
```

将 `Rustle Sync.app` 拖入「应用程序」并启动。菜单栏应用的管理端口只绑定回环地址，内置 CLI 位于 `/Applications/Rustle Sync.app/Contents/MacOS/rustle-sync`。

- **配置与日志：** 状态数据与 `config.json` 位于 `~/Library/Application Support/Rustle Sync`（首次启动且尚无配置时会自动生成带注释的 `config.json` 模板）；日志位于 `~/Library/Logs/Rustle Sync/daemon.log`（超过 5 MiB 自动轮转到 `daemon.log.1`）。如需自定义端口或启用 `webui.force_https`（支持本地自签名 `ssl_certificate`），修改 `config.json` 后从菜单重启守护进程。
- **快捷控制：** 菜单栏每五秒刷新本机状态，显示暂停、错误、近期文件传输活动（空闲不代表所有文件均已同步）、活跃共享及各共享在线对端数。可选择 **Pause Sync** / **Resume Sync** 暂停或恢复全局同步，通过 **Shares** 子菜单打开本地目录或重扫未暂停的普通共享，并通过 **Status & Diagnostics** 查看未确认告警。如果管理接口启用了认证，原生快捷控制会停用，提示前往 Web UI 登录并管理同步；菜单栏不读取或保存认证凭据。
- **选择性同步占位符：** 打开 `.rsls` 占位文件会启动或唤起 `Rustle Sync.app`，并在 Web UI 中定位到对应共享视图以便发起下载（打开占位符不会自动下载文件）。
- **开机自启与异常恢复：** 可通过菜单栏 **Launch at Login** 开关按用户配置 LaunchAgent（`~/Library/LaunchAgents/io.github.zhongkechen.rustle-sync.plist`）。守护进程异常退出时会自动按退避间隔有限重试，系统休眠唤醒后也会重新检查并恢复。
- **macOS 权限指引：** 如系统拦截对「桌面」「文稿」「下载」、外置磁盘或局域网发现的访问，请在「系统设置 → 隐私与安全性」中为 Rustle Sync 开启「文件和文件夹」（或「完全磁盘访问权限」）与「本地网络」，然后点击 **Restart Daemon**。目录暂时不可访问时，已有文件与同步历史不会被删除。

### Homebrew（macOS 与 Linux）

[项目 tap](https://github.com/zhongkechen/homebrew-tap) 自 `v0.6.0` 起分发已验证的稳定版。预发布请继续使用直接下载或软件包安装方式。

```sh
# Apple Silicon macOS 应用（可选）
brew install --cask zhongkechen/tap/rustle-sync

# Apple Silicon macOS 或 Linux 独立 Rust CLI（可选）
brew install --formula zhongkechen/tap/rustle-sync-cli
rustle-sync --version
rustle-sync cli --help
brew services start zhongkechen/tap/rustle-sync-cli  # 仅在需要后台守护进程时执行
brew services list
brew services stop zhongkechen/tap/rustle-sync-cli
```

项目 cask 可分发未经 Apple 公证的 ad-hoc 签名应用。若 macOS 阻止首次启动，请核对官方发布来源和 SHA-256，仅在确认可信后通过「隐私与安全性」中的「仍要打开」单独授权应用。不要全局关闭 Gatekeeper。参见 [Apple 官方说明](https://support.apple.com/zh-cn/102445)。

Formula 安装 `rustle-sync`，菜单栏应用继续使用其内置 CLI。若已有 Python CLI，使用 `command -v rustle-sync` 检查 PATH，或显式调用 `$(brew --prefix)/bin/rustle-sync`。独立服务的状态目录为 `$(brew --prefix)/var/rustle-sync-cli`，配置文件为 `$(brew --prefix)/etc/rustle-sync-cli/config.json`，日志位于 `$(brew --prefix)/var/log/rustle-sync-cli.log`。默认管理地址为 [127.0.0.1:8889](http://127.0.0.1:8889/gui/)，同步监听端口为 36482，与应用默认端口 8888/36481 分开。管理地址应保持为回环地址；按需修改服务配置并重启。如同时运行两个守护进程，应使用不同状态目录及监听端口，不得同时使用同一共享或状态卷。

使用 `brew upgrade --cask zhongkechen/tap/rustle-sync` 或 `brew upgrade --formula zhongkechen/tap/rustle-sync-cli` 升级。升级独立服务前先停止它，升级后按需启动。永久卸载应用前退出应用并关闭登录时启动，执行 `brew uninstall --cask zhongkechen/tap/rustle-sync`。独立 CLI 须先停止服务，再执行 `brew uninstall --formula zhongkechen/tap/rustle-sync-cli`。正常卸载不会主动删除配置、设备状态或同步文件；升级前应备份状态，无需为卸载而删除状态卷。

发布门控及剩余验收参见[维护者指南](../packaging/homebrew/README.zh-CN.md)。

### Python 包（PyPI）

在 Linux 或 macOS 上使用 Python 3.13 或更新版本及支持 PSK 的 OpenSSL 构建，在虚拟环境中安装已发布的包：

```sh
python3 -c 'import ssl; assert ssl.HAS_PSK'
python3 -m venv .rustle-venv
. .rustle-venv/bin/activate
python3 -m pip install 'rustle-sync==0.6.1'
rustle-sync --version
```

可用版本参见 [PyPI 项目](https://pypi.org/project/rustle-sync/)（预发布版使用 PEP 440 版本号，例如 `0.5.0a2`）。

### Rust 包（crates.io）

如需自行编译发布版 crate，请使用稳定版 Rust、C 工具链、pkg-config 和 OpenSSL 开发头文件及库，从 [crates.io](https://crates.io/crates/rustle-sync) 安装：

```sh
cargo install --locked --version '=0.6.1' rustle-sync
rustle-sync --version
```

如需从开发分支源码构建，而非安装已发布版本，参见[本地开发与测试](development.zh-CN.md#开发入口)。

### 容器镜像

可直接使用的 `ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1`（推荐）与 `ghcr.io/zhongkechen/rustle-sync-python:v0.6.1` 启动命令请参见 [README 快速开始 — Docker](../README.zh-CN.md#dockerlinux-amd64--arm64)。可重启的 Compose 部署见[守护进程 Docker Compose](rustle-sync-daemon.zh-CN.md#docker-compose)和 [Hub Docker Compose](rustle-sync-hub.zh-CN.md#docker-compose)。

## 运行模式

### 守护进程模式

启动常驻同步节点，然后打开 [Web 管理界面](http://127.0.0.1:8888/gui/)：

```sh
rustle-sync serve --storage ./.rustle-sync --listen 0.0.0.0:36481 --http 127.0.0.1:8888
```

也可通过 `rustle-sync serve --config /path/to/config.json` 加载 JSON 配置。systemd、配置校验及管理认证详见[守护进程部署](rustle-sync-daemon.zh-CN.md)。

### Hub 模式

如需自托管对端发现与中继，可单独启动 Hub，提供 Tracker、Relay、`/sync.conf` 和可选的 DHT 引导：

```sh
rustle-sync hub --tracker 0.0.0.0:3000 --relay 0.0.0.0:3001 --conf 127.0.0.1:8080 --dht 0.0.0.0:6881
```

部署与分享链接落地页配置详见 [Hub 指南](rustle-sync-hub.zh-CN.md)。

[返回文档目录](../README.zh-CN.md#更多详细文档)
