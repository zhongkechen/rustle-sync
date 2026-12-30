# Rustle Sync (`rustle-sync`)

[![GitHub Release](https://img.shields.io/github/v/release/zhongkechen/rustle-sync)](https://github.com/zhongkechen/rustle-sync/releases)
[![Crates.io](https://img.shields.io/crates/v/rustle-sync)](https://crates.io/crates/rustle-sync)
[![PyPI](https://img.shields.io/pypi/v/rustle-sync)](https://pypi.org/project/rustle-sync/)
[![License](https://img.shields.io/github/license/zhongkechen/rustle-sync)](LICENSE)
[![Rust CI](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/rust-ci.yml?branch=master&label=Rust%20CI)](https://github.com/zhongkechen/rustle-sync/actions/workflows/rust-ci.yml)
[![Python CI](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/python-ci.yml?branch=master&label=Python%20CI)](https://github.com/zhongkechen/rustle-sync/actions/workflows/python-ci.yml)
[![macOS CI](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/macos-ci.yml?branch=master&label=macOS%20CI)](https://github.com/zhongkechen/rustle-sync/actions/workflows/macos-ci.yml)
[![Packaging CI](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/packaging-ci.yml?branch=master&label=Packaging%20CI)](https://github.com/zhongkechen/rustle-sync/actions/workflows/packaging-ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/zhongkechen/rustle-sync/codeql.yml?branch=master&label=CodeQL)](https://github.com/zhongkechen/rustle-sync/actions/workflows/codeql.yml)

[English](README.md) | 简体中文

**基于密钥的 P2P 文件同步工具，无需厂商服务器或设备配对。** 创建共享、在另一台设备粘贴密钥即可开始同步——完全开源（MPL-2.0），支持可选的自托管发现与中继。

![Rustle Sync 演示：创建加密共享、复制密钥、在另一台设备粘贴加入并完成同步](docs/assets/demo-zh.gif)

## 项目概述

Rustle Sync 是一个完全开源的点对点（P2P）文件同步工具。它能在多台设备之间同步文件夹，无需中心服务器或云盘账号，还可以通过支持 10 种语言的内置网页界面配置和管理同步。

- **轻松创建和加入共享。** 选择目录即可生成共享密钥；在其他设备上粘贴密钥并选择本地目录即可加入，无需单独配对设备。密钥决定只读或读写权限。
- **临时发文件。** 生成一个会过期的链接，不用为一次传输建立长期共享。
- **断点续传。** 传输中断后可继续，甚至可从拥有相同文件版本的其他设备续传。
- **选择性同步。** 只同步需要的文件，也可保存无法解密的密文副本，或在开启归档后恢复旧版本。
- **跨网络同步。** 在局域网自动发现对端，或自建发现与中继服务，在无法直连时继续传输。
- **与 Resilio Sync 的部分标准共享互操作。** 通过已知地址直连对端，拉取或发布文件。

### 设计对比

Rustle Sync、Resilio Sync 和 Syncthing 都可在对端之间同步文件，无需中心云存储。差别主要在于如何加入共享、如何找到对端，以及本机保留哪些文件。

| 设计维度 | Rustle Sync | Resilio Sync | Syncthing |
| --- | --- | --- | --- |
| 开源与实现语言 | 是，采用 [MPL-2.0](LICENSE)。Python 版用于功能验证，[Rust](rust/README.md) 版适合生产部署。 | 否，采用[专有许可](https://help.resilio.com/hc/en-us/articles/31116248751123-Licensing-in-Resilio-Sync-3-0)。实现语言未公开确认。 | 是，采用 [MPL-2.0](https://github.com/syncthing/syncthing/blob/main/LICENSE)。核心使用 [Go](https://github.com/syncthing/syncthing/blob/main/go.mod)。 |
| 维护状态（2026 年 12 月） | **积极开发中。** 持续增加功能并完善 Rust 实现。 | **低频维护（个人桌面版）。** 据[官方更新记录](https://help.resilio.com/hc/en-us/articles/31386579044755-Resilio-Sync-3-0-change-log)，3.1.2 与 3.1.3 相隔一年多，后者主要修复兼容性和缺陷。 | **积极维护中。** [v2.2.0](https://github.com/syncthing/syncthing/releases/tag/v2.2.0) 于 2026 年 12 月 8 日发布，包含安全修复。 |
| 共享加入与权限模型 | **普通共享：** 通过密钥加入，密钥决定只读或读写权限，无需设备配对。**[高级共享](docs/rustle-sync-usage.zh-CN.md#高级共享)：** 支持逐成员审批、授权和撤销。 | **普通共享：** 通过密钥加入，密钥决定只读或读写权限，无需设备配对。**[高级共享](https://help.resilio.com/hc/en-us/articles/204754679-What-s-the-difference-between-Standard-and-Advanced-folders)：** 支持逐成员审批、授权和撤销。 | 通过[设备 ID](https://docs.syncthing.net/intro/getting-started.html)添加对端并选择可同步的文件夹。[仅发送和仅接收模式](https://docs.syncthing.net/users/foldertypes.html)控制本机行为，而非远端成员角色。 |
| 发现与中继 | **无需厂商服务器。** 支持局域网或已知地址直连；可选[自托管 Hub](docs/rustle-sync-hub.zh-CN.md) 提供 Tracker 和中继（默认关闭）。可按文件夹启用 [BEP 5 DHT](docs/adr/0007-dht-peer-discovery.zh-CN.md)，支持自建引导节点，默认无公共引导节点。 | 支持局域网或已知地址直连，默认启用厂商 [Tracker](https://help.resilio.com/hc/en-us/articles/204754759-What-ports-and-protocols-are-used-by-Sync) 和[中继](https://help.resilio.com/hc/en-us/articles/204754779-What-is-a-Relay-Server)。关闭两者后，无法自动发现互联网对端或使用中继回退，跨网络连接新对端需手动配置可直达的地址。早期版本支持 [DHT](https://help.resilio.com/hc/en-us/articles/206216855-Resilio-Sync-change-log)，后取消官方支持；官方也不支持自定义 Tracker 或中继。 | **无需厂商服务器。** 默认启用公共 [HTTPS 发现](https://docs.syncthing.net/specs/globaldisco-v3.html)和中继；也可使用局域网、静态地址或自建[发现](https://docs.syncthing.net/users/stdiscosrv.html)和[中继](https://docs.syncthing.net/users/strelaysrv.html)服务器。 |
| 直连传输协议 | TCP 和 [uTP v1（BEP 29）](https://www.bittorrent.org/beps/bep_0029.html)；不支持 uTP2 或 uTP3。QUIC 计划中（[ADR 0008](docs/adr/0008-quic-direct-transport.zh-CN.md)）。 | TCP、[uTP 和 uTP2](https://help.resilio.com/hc/en-us/articles/360001331930-Performance-overview)、[uTP3（ZGT）](https://docs.resilio.com/content/jobs/agent_connectivity_map_in_a_job/)。 | [TCP 和 QUIC](https://docs.syncthing.net/users/firewall.html)，不使用 uTP。 |
| 选择性下载与忽略规则 | 支持忽略规则和 Web UI 选择性下载。Linux 与 macOS 可开启 `.rsls` 占位符显示未下载文件。 | 支持[忽略规则](https://help.resilio.com/hc/en-us/articles/205458165-Ignoring-files-in-Sync-Ignore-List)和[选择性同步](https://help.resilio.com/hc/en-us/articles/205458095-Selective-Sync)，在支持的桌面和移动客户端提供占位符或按需下载。 | 支持[忽略规则](https://docs.syncthing.net/users/ignoring.html)，但不支持基于占位符的按需下载。 |
| 密文副本 | 用 F 密钥让对端存储和提供密文，但不能解密。 | 用 [F 密钥](https://help.resilio.com/hc/en-us/articles/207370466-Encrypted-folders)让对端存储和提供密文，但不能解密。 | 用 [Receive Encrypted](https://docs.syncthing.net/users/untrusted.html) 在不受信任设备上保存密文，在可信端设置文件夹密码。 |
| 一次性传输 | 用有有效期的链接一次性发送文件，无需创建长期共享。 | 用有有效期的链接[一次性发送文件](https://help.resilio.com/hc/en-us/articles/115000401010-Sharing-single-file)，无需创建长期共享。 | 不支持。 |
| 完整后量子保护 | **计划中。** [ADR 0002](docs/adr/0002-hybrid-post-quantum-transport.zh-CN.md) 混合后量子密钥交换；[ADR 0003](docs/adr/0003-encrypted-shares-and-ciphertext-replicas.zh-CN.md) 新加密共享格式与混合签名。 | 不支持。普通共享使用 [Ed25519 签名](https://help.resilio.com/hc/en-us/articles/206767810-Key-structure-and-flow)和传统的 [SRP/DHE-PSK 密钥交换](https://help.resilio.com/hc/en-us/articles/207371636-Power-user-preferences)。 | 不支持完整保护。[Go TLS](https://go.dev/doc/go1.26#crypto/tls) 支持混合后量子密钥交换，但[设备认证](https://docs.syncthing.net/dev/device-ids.html)仍使用 Ed25519。 |

> **免责声明**
>
> **Rustle Sync** 是独立项目，与 Resilio Sync 的发行方无关联，也未获其背书。提及该产品仅用于标识对比对象及说明互操作性。本仓库不分发该产品的专有源码、二进制文件或许可证材料。

## 快速开始

### 最快体验路径

按平台选择最快的启动方式（可将示例中的 `v0.6.0` 替换为 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 上的最新版本）：

- **Docker（Linux `amd64` / `arm64`，一键启动）：**

  ```sh
  install -d -m 700 rustle-config &&
    printf '{"webui":{"login":"admin","password":"%s"}}\n' "$(openssl rand -hex 24)" > rustle-config/rustle-sync.json &&
    chmod 0644 rustle-config/rustle-sync.json &&
    docker run -d --name rustle-sync \
      -p 127.0.0.1:8888:8888 -p 36481:36481/tcp -p 36481:36481/udp \
      -v rustle-sync-data:/data \
      --mount "type=bind,src=$PWD/rustle-config/rustle-sync.json,dst=/config/rustle-sync.json,readonly" \
      ghcr.io/zhongkechen/rustle-sync-rust:v0.6.0
  ```

  打开 <http://127.0.0.1:8888/gui/>，使用用户名 `admin` 和 `rustle-config/rustle-sync.json` 中生成的随机密码登录。挂载同步目录及 UID 10001 权限说明参见下方[容器镜像](#容器镜像)。

- **macOS（Apple Silicon / M 系列 `.dmg`）：** 从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 下载 `rustle-sync-0.6.0-macos-arm64.dmg` 及其 `.sha256` 文件，校验后将 `Rustle Sync.app` 拖入「应用程序」并启动。详情参见下方[macOS 应用](#macos-应用仅支持-m-系列处理器)（也可通过 [Homebrew](#homebrewmacos-与-linux) 安装）。

![Rustle Sync Web UI：显示一个活跃的加密共享与一个在线对端](docs/assets/webui-screenshot-zh.png)

### 安装

从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 选择已发布的版本，并按需选择下文的一种安装方式。各安装渠道应使用相同的发布版本。以下命令以 `v0.6.0` 为例，请替换为实际发布的版本，并仅使用该版本已提供的安装包和镜像。

> 稳定版 `v0.6.0` 支持 Linux（`x86_64` 与 `aarch64`）及 Apple Silicon macOS（`arm64`）。同步重要数据前请先备份；在不同实现之间测试切换时请使用独立状态卷。实验性功能和预发布版不代表稳定版本兼容承诺。

#### Linux 独立二进制（推荐）

从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 下载匹配架构的 `rustle-sync-<版本>-linux-x86_64.tar.gz` 或 `rustle-sync-<版本>-linux-aarch64.tar.gz` 及其 `.sha256` 文件，放在同一目录。无需另装 Rust、OpenSSL 或 SQLite，Web UI 也已内置。支持基线为 glibc 2.35、Linux 内核 5.15 或以上（Ubuntu 22.04+、Debian 12+）；不支持 musl 或 RHEL/Rocky 9 的 glibc 2.34。

```sh
version=0.6.0
arch=$(uname -m)  # x86_64 或 aarch64
archive="rustle-sync-$version-linux-$arch.tar.gz"
sha256sum -c "$archive.sha256" &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 0755 "${archive%.tar.gz}/rustle-sync" "$HOME/.local/bin/rustle-sync" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rustle-sync --version
```

请将 `$HOME/.local/bin` 加入 shell 的 `PATH`。随包提供非 root systemd 服务示例，参见[守护进程部署](docs/rustle-sync-daemon.zh-CN.md#linux-独立二进制与-systemd)。

#### macOS 应用（仅支持 M 系列处理器）

如果所选版本提供 Apple Silicon 安装包，从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 下载 `rustle-sync-<版本>-macos-arm64.dmg` 及其 `.sha256` 文件。在下载目录校验后再打开 DMG：

```sh
shasum -a 256 -c rustle-sync-0.6.0-macos-arm64.dmg.sha256
```

将 `Rustle Sync.app` 拖入「应用程序」并启动。菜单栏应用的管理端口只绑定回环地址，内置 CLI 位于 `/Applications/Rustle Sync.app/Contents/MacOS/rustle-sync`。

- **配置与日志：** 状态数据与 `config.json` 位于 `~/Library/Application Support/Rustle Sync`（首次启动且尚无配置时会自动生成带注释的 `config.json` 模板）；日志位于 `~/Library/Logs/Rustle Sync/daemon.log`（超过 5 MiB 自动轮转到 `daemon.log.1`）。如需自定义端口或启用 `webui.force_https`（支持本地自签名 `ssl_certificate`），修改 `config.json` 后从菜单重启守护进程。
- **快捷控制：** 菜单栏每五秒刷新本机状态，显示暂停、错误、近期文件传输活动（空闲不代表所有文件均已同步）、活跃共享及各共享在线对端数。可选择 **Pause Sync** / **Resume Sync** 暂停或恢复全局同步，通过 **Shares** 子菜单打开本地目录或重扫未暂停的普通共享，并通过 **Status & Diagnostics** 查看未确认告警。如果管理接口启用了认证，原生快捷控制会停用，提示前往 Web UI 登录并管理同步；菜单栏不读取或保存认证凭据。
- **选择性同步占位符：** 打开 `.rsls` 占位文件会启动或唤起 `Rustle Sync.app`，并在 Web UI 中定位到对应共享视图以便发起下载（打开占位符不会自动下载文件）。
- **开机自启与异常恢复：** 可通过菜单栏 **Launch at Login** 开关按用户配置 LaunchAgent（`~/Library/LaunchAgents/io.github.zhongkechen.rustle-sync.plist`）。守护进程异常退出时会自动按退避间隔有限重试，系统休眠唤醒后也会重新检查并恢复。
- **macOS 权限指引：** 如系统拦截对「桌面」「文稿」「下载」、外置磁盘或局域网发现的访问，请在「系统设置 → 隐私与安全性」中为 Rustle Sync 开启「文件和文件夹」（或「完全磁盘访问权限」）与「本地网络」，然后点击 **Restart Daemon**。目录暂时不可访问时，已有文件与同步历史不会被删除。

#### Homebrew（macOS 与 Linux）

[项目 tap](https://github.com/zhongkechen/homebrew-tap) 自 `v0.6.0` 起分发已验证的稳定版。
预发布请继续使用上下文中的直接下载或软件包安装方式。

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

项目 cask 可分发未经 Apple 公证的 ad-hoc 签名应用。若 macOS 阻止首次启动，
请核对官方发布来源和 SHA-256，仅在确认可信后通过「隐私与安全性」中的「仍要打开」
单独授权应用。不要全局关闭 Gatekeeper。参见
[Apple 官方说明](https://support.apple.com/zh-cn/102445)。

Formula 安装 `rustle-sync`，菜单栏应用继续使用其内置 CLI。若已有
Python CLI，使用 `command -v rustle-sync` 检查 PATH，或显式调用
`$(brew --prefix)/bin/rustle-sync`。独立服务的状态目录为
`$(brew --prefix)/var/rustle-sync-cli`，配置文件为
`$(brew --prefix)/etc/rustle-sync-cli/config.json`，日志位于
`$(brew --prefix)/var/log/rustle-sync-cli.log`。默认管理地址为
[127.0.0.1:8889](http://127.0.0.1:8889/gui/)，同步监听端口为 36482，与应用
默认端口 8888/36481 分开。管理地址应保持为回环地址；按需修改服务配置并重启。
如同时运行两个守护进程，应使用不同状态目录及监听端口，不得同时使用同一共享
或状态卷。

使用 `brew upgrade --cask zhongkechen/tap/rustle-sync` 或
`brew upgrade --formula zhongkechen/tap/rustle-sync-cli` 升级。升级独立服务前
先停止它，升级后按需启动。永久卸载应用前退出应用并关闭登录时启动，
执行 `brew uninstall --cask zhongkechen/tap/rustle-sync`。独立 CLI 须先停止
服务，再执行 `brew uninstall --formula zhongkechen/tap/rustle-sync-cli`。
正常卸载不会主动删除配置、设备状态或同步文件；升级前应备份状态，
无需为卸载而删除状态卷。

发布门控及剩余验收参见[维护者指南](packaging/homebrew/README.zh-CN.md)。

#### Python 包（PyPI）

在 Linux 或 macOS 上使用 Python 3.13 或更新版本及支持 PSK 的 OpenSSL 构建，在虚拟环境中安装已发布的包：

```sh
python3 -c 'import ssl; assert ssl.HAS_PSK'
python3 -m venv .rustle-venv
. .rustle-venv/bin/activate
python3 -m pip install 'rustle-sync==0.6.0'
rustle-sync --version
```

可用版本参见 [PyPI 项目](https://pypi.org/project/rustle-sync/)（预发布版使用 PEP 440 版本号，例如 `0.5.0a2`）。

#### Rust 包（crates.io）

如需自行编译发布版 crate，请使用稳定版 Rust、C 工具链、pkg-config 和 OpenSSL 开发头文件及库，从 [crates.io](https://crates.io/crates/rustle-sync) 安装：

```sh
cargo install --locked --version '=0.6.0' rustle-sync
rustle-sync --version
```

容器部署参见下方[容器镜像](#容器镜像)。如需从开发分支源码构建，而非安装已发布版本，参见[本地开发与测试](docs/development.zh-CN.md#开发入口)。

### 守护进程模式

启动常驻同步节点，然后打开 [Web 管理界面](http://127.0.0.1:8888/gui/)：

```sh
rustle-sync serve --storage ./.rustle-sync --listen 0.0.0.0:36481 --http 127.0.0.1:8888
```

也可通过 `rustle-sync serve --config /path/to/config.json` 加载 JSON 配置。

### Hub 模式

如需自托管对端发现与中继，可单独启动 Hub，提供 Tracker、Relay、`/sync.conf` 和可选的 DHT 引导：

```sh
rustle-sync hub --tracker 0.0.0.0:3000 --relay 0.0.0.0:3001 --conf 127.0.0.1:8080 --dht 0.0.0.0:6881
```

### 容器镜像

使用 GitHub Container Registry 中带发布版本标签的 Linux AMD64/ARM64 镜像：
`ghcr.io/zhongkechen/rustle-sync-rust:v0.6.0`（推荐）或
`ghcr.io/zhongkechen/rustle-sync-python:v0.6.0`。将示例标签替换为实际选择的
[GitHub Release](https://github.com/zhongkechen/rustle-sync/releases) 标签。Docker 会自动选用对应架构。若镜像是私有的，请先登录 GHCR。

先设置管理界面的登录凭据。配置文件须能被容器内的 UID 10001 读取，
同时将宿主机上的配置目录设为私有。下面的命令会生成随机密码；打开 Web 界面时使用用户名 `admin` 和配置文件中的密码。

```sh
install -d -m 700 rustle-config
password=$(openssl rand -hex 24)
printf '{"webui":{"login":"admin","password":"%s"}}\n' "$password" > rustle-config/rustle-sync.json
chmod 0644 rustle-config/rustle-sync.json
```

```sh
docker run -d --name rustle-sync \
  -p 127.0.0.1:8888:8888 -p 36481:36481/tcp -p 36481:36481/udp \
  -v rustle-sync-data:/data \
  --mount "type=bind,src=$PWD/rustle-config/rustle-sync.json,dst=/config/rustle-sync.json,readonly" \
  ghcr.io/zhongkechen/rustle-sync-rust:v0.6.0
```

打开 <http://127.0.0.1:8888/gui/>。管理端口应保持绑定在宿主机的回环地址。
部署的两个版本通过[双向切换验证](docs/development.zh-CN.md#验证本地存储)前，请各自使用独立的数据卷。
同一数据卷一次只能由一个守护进程使用。需要同步的目录可另行挂载，
并给容器的 UID 10001 写权限。两个镜像都可以传入 `hub`、`cli` 等子命令。

### 更多详细文档

- [命令行用法](python/docs/cli.zh-CN.md)：Rust 与 Python 共用的 `cli`、`decrypt` 和 `migrate` 命令（列举、拉取、续传、发布、删除、F 副本离线恢复与状态迁移）。
- [Python API](python/docs/python-api.zh-CN.md)：在 Python 程序中使用 Rustle Sync。
- [守护进程部署](docs/rustle-sync-daemon.zh-CN.md)：启动节点、配置监听地址、状态目录和管理认证。
- [守护进程日常使用](docs/rustle-sync-usage.zh-CN.md)：创建和加入共享、选择性下载、恢复文件和双节点验证。
- [高级共享](docs/rustle-sync-usage.zh-CN.md#高级共享)介绍邀请、审批和逐成员授权。
- [Hub 指南](docs/rustle-sync-hub.zh-CN.md)：自建 Tracker、中继、DHT 引导和分享链接落地页。
- [本地开发与测试](docs/development.zh-CN.md)介绍开发环境、端到端测试和存储验证。
- [ADR 0001](docs/adr/0001-local-storage-format.zh-CN.md) 描述 Python 与 Rust 共用的本地存储格式 v1 草案。本地加密和密钥保护尚在规划中，当前数据卷和备份可能包含可直接读取的密钥。
- [ADR 0004](docs/adr/0004-snapshot-replay-and-rollback-protection.zh-CN.md) 提议用签名快照的父节点和持久化检查点防止旧版本及删除记录被重放。
- [ADR 0005](docs/adr/0005-post-quantum-advanced-sharing.zh-CN.md) 提议为高级共享引入后量子保护、独立的设备签名和可撤销授权，并提供从现有高级共享显式迁移的流程。
- [ADR 0006](docs/adr/0006-web-ui-form-login.zh-CN.md) 提议为 Web UI 默认提供登录表单，保留可选的 HTTP Basic Auth 弹窗和现有管理 API 客户端的认证方式。
- [ADR 0007](docs/adr/0007-dht-peer-discovery.zh-CN.md) 说明如何启用 DHT 发现、哪些信息会对外可见，以及如何排除其他发现途径来验证 DHT。
- [ADR 0008](docs/adr/0008-quic-direct-transport.zh-CN.md) 提议增加可选的 QUIC 对端直连传输。
- [贡献指南](CONTRIBUTING.zh-CN.md)介绍 Rust 与 Python 的一致性要求、数据保护和验证方法。

## 许可证

当前源码采用 [Mozilla Public License 2.0](LICENSE)。
