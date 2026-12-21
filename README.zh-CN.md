# Rustle Sync (`rustle-sync`)

[English](README.md) | 简体中文

## 项目概述

Rustle Sync 是一个开源的点对点（P2P）文件同步工具。它能在多台设备之间同步文件夹，无需中心服务器或云盘账号，还可以通过内置网页界面配置和管理同步。

- **用一个密钥加入共享。** 粘贴密钥，选好本地目录即可，无需单独配对设备。密钥决定你拥有只读还是读写权限。
- **临时发文件。** 生成一个会过期的链接，不用为一次传输建立长期共享。
- **断了接着传。** 传输中断后可以继续；另一台设备有同一文件版本时，也可以换个来源。
- **决定每台设备保留什么。** 可以只同步需要的文件、保存无法解密的密文副本，或在开启归档后找回旧版本。
- **跨网络同步。** 在局域网自动发现对端，或自建发现与中继服务，在无法直连时继续传输。
- **与 Resilio Sync 的部分标准共享互操作。** 通过已知地址直连对端，拉取或发布文件。

### 设计对比

三者都可在对端之间同步文件，无需中心云存储。差别主要在于如何加入共享、如何找到对端，以及本机保留哪些文件。

| 设计维度 | Rustle Sync | Resilio Sync | Syncthing |
| --- | --- | --- | --- |
| 是否开源 | 当前源码采用 [MPL-2.0](LICENSE)。 | 否，采用[专有许可](https://help.resilio.com/hc/en-us/articles/31116248751123-Licensing-in-Resilio-Sync-3-0)。 | 是，采用 [MPL-2.0](https://github.com/syncthing/syncthing/blob/main/LICENSE)。 |
| 维护状态（2026 年 12 月） | **积极开发中。** 持续增加功能并完善 Rust 实现。 | **低频维护（个人桌面版）。** 据[官方更新记录](https://help.resilio.com/hc/en-us/articles/31386579044755-Resilio-Sync-3-0-change-log)，3.1.2 与 3.1.3 相隔一年多，后者主要修复兼容性和缺陷。 | **积极维护中。** [v2.2.0](https://github.com/syncthing/syncthing/releases/tag/v2.2.0) 于 2026 年 12 月 8 日发布，包含安全修复。 |
| 实现语言 | 提供 Python 和 [Rust](rust/README.md) 两个版本：Python 版主要用于功能验证，Rust 版推荐用于生产部署。 | 公开文档未确认。 | 核心使用 [Go](https://github.com/syncthing/syncthing/blob/main/go.mod)。 |
| 如何加入共享 | 粘贴文件夹密钥或包含密钥的链接，无需单独配对设备。 | 标准文件夹使用密钥，也支持用链接或二维码分发共享。 | 先通过 [设备 ID](https://docs.syncthing.net/intro/getting-started.html) 添加对端，再选择这些设备可以同步的文件夹。 |
| 权限模型 | 密钥决定只读或读写；普通密钥共享不支持逐成员审批或撤销。 | [高级文件夹](https://help.resilio.com/hc/en-us/articles/204754679-What-s-the-difference-between-Standard-and-Advanced-folders) 支持成员角色、审批和撤销。 | 设备访问与[本机文件夹模式](https://docs.syncthing.net/users/foldertypes.html)分开；「仅发送」和「仅接收」控制本机行为，不是授予远端成员的角色。 |
| 发现与中继 | 使用已知地址或局域网发现，或用一个[自托管 Hub](docs/rustle-sync-hub.zh-CN.md)提供 Tracker、中继和分享落地页。 | 优先直连；无法直连时可使用[厂商提供的中继](https://help.resilio.com/hc/en-us/articles/204754779-What-is-a-Relay-Server)。 | 提供公共服务，也可分别自建[发现服务器](https://docs.syncthing.net/users/stdiscosrv.html)和[中继服务器](https://docs.syncthing.net/users/strelaysrv.html)。 |
| DHT 对端发现 | **按文件夹启用。** Rust 和 Python 节点可使用自建引导节点，通过 [BEP 5 DHT](docs/adr/0007-dht-peer-discovery.zh-CN.md) 发现彼此。默认未配置公共引导节点。 | **尚未确认。** Linux 2.8.1 和 3.1.3 均拒绝了[隔离实验的引导配置](https://github.com/zhongkechen/rustle-sync/pull/293)。 | 官方文档中的[全局发现协议](https://docs.syncthing.net/specs/globaldisco-v3.html)通过 HTTPS 按设备 ID 查询地址。 |
| 文件夹同步是否依赖厂商中央服务器 | **无需。** 可通过局域网发现或已知地址直连。Tracker 和中继默认关闭，可按需自托管。 | **标准文件夹同步可选。** 默认启用 Resilio 的 Tracker 和中继。关闭两者后，网络可达的对端可通过局域网发现或已知地址直连同步。[网络行为](https://help.resilio.com/hc/en-us/articles/204754759-What-ports-and-protocols-are-used-by-Sync) | **无需。** 默认启用公共全局发现和中继。关闭两者后，仍可使用局域网发现或静态地址。[配置说明](https://docs.syncthing.net/users/config.html#config-option-options.globalannounceenabled) |
| 直连传输协议 | TCP 和 [uTP v1（BEP 29）](https://www.bittorrent.org/beps/bep_0029.html)；不支持 uTP2 或 uTP3。 | Sync 支持 TCP 和 uTP，包括[用于广域网优化的 uTP2](https://help.resilio.com/hc/en-us/articles/360001331930-Performance-overview)。[uTP3（ZGT）](https://docs.resilio.com/content/jobs/agent_connectivity_map_in_a_job/)见企业 Agent 文档；个人版尚未实测。 | [TCP 和 QUIC](https://docs.syncthing.net/users/firewall.html)，不使用 uTP。 |
| 选择性下载 | 在 Web UI 选择文件。Linux 可开启占位符显示未下载文件，仍从 Web UI 启动下载。 | [Selective Sync](https://help.resilio.com/hc/en-us/articles/205458095-Selective-Sync) 在支持的桌面和移动客户端中集成占位符或按需下载。 | [忽略规则](https://docs.syncthing.net/users/ignoring.html)可排除不想同步的路径，不等于占位符式按需下载。 |
| 密文副本 | 用 F 密钥让对端存储和提供密文，但不能解密。 | [加密节点](https://help.resilio.com/hc/en-us/articles/207370466-Encrypted-folders)同样可用 F 密钥存储密文。 | 用 [Receive Encrypted](https://docs.syncthing.net/users/untrusted.html) 在不受信任设备上保存密文，在可信端设置文件夹密码。 |
| 一次性传输 | 用有有效期的链接发文件，不必创建长期共享。 | 支持用链接[一次性发送文件](https://help.resilio.com/hc/en-us/articles/115000401010-Sharing-single-file)，与持续同步文件夹分开。 | 核心流程是持续同步文件夹，不提供用链接一次性发送文件。 |
| 后量子加密 | **计划中。** [ADR 0002](docs/adr/0002-hybrid-post-quantum-transport.zh-CN.md) 提议为同步连接引入混合[后量子密钥交换](https://www.nist.gov/pqc)，保留与旧节点的互操作能力。[ADR 0003](docs/adr/0003-encrypted-shares-and-ciphertext-replicas.zh-CN.md) 提议为新加密共享格式引入混合签名和独立的密文副本密钥。两项设计都需随 AI 辅助密码分析的发展持续评估。 | [Sync 公开安全文档](https://help.resilio.com/hc/en-us/sections/201054299-Security-Architecture)未列出迁移路线图。 | [新设备证书使用 Ed25519](https://docs.syncthing.net/dev/device-ids.html)；此处未评估后量子密钥交换。 |

> **免责声明**
>
> **Rustle Sync** 是独立项目，与 Resilio Sync 的发行方无关联，也未获其背书。提及该产品仅用于标识对比对象及说明互操作性。本仓库不分发该产品的专有源码、二进制文件或许可证材料。

## 快速开始

### 安装

需要 Linux 或 macOS 上的 Python 3.13 或以上版本。Python 守护进程还需要支持 PSK 的 OpenSSL 构建（`python3 -c 'import ssl; print(ssl.HAS_PSK)'` 必须输出 `True`）。从仓库根目录执行：

```sh
python3 -m pip install ./python
```

### macOS 应用（仅支持 M 系列处理器）

Rustle Sync 支持 Apple Silicon（M1/M2/M3/M4，`arm64`）架构的 macOS，并通过原生 FSEvents 提供文件变更通知。在 M 系列 Mac 上可构建独立的 `.dmg` 安装包（包含菜单栏应用 `Rustle Sync.app` 与原生 `rustle-sync` 命令行程序）：

```sh
brew install openssl@3
bash packaging/macos/build-dmg.sh
```

脚本会在 `dist/` 下生成 `rustle-sync-<version>-macos-arm64.dmg` 及 `.sha256` 校验文件。将 `Rustle Sync.app` 拖入「应用程序」即可使用；内置 CLI 位于 `/Applications/Rustle Sync.app/Contents/MacOS/rustle-sync`。发布 GitHub Release 时，`macOS DMG (Apple Silicon)` workflow 也会自动构建并上传该 `.dmg` 安装包。

菜单栏应用的管理端口只绑定回环地址。如需自定义端口，在其 `config.json` 中设置 `webui.listen`，然后从菜单重启守护进程。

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

Python 和 Rust 由独立的 workflow 构建并运行冒烟测试，再将 Linux AMD64 和 ARM64 镜像发布到 GHCR：
`ghcr.io/zhongkechen/rustle-sync-python:master` 和
`ghcr.io/zhongkechen/rustle-sync-rust:master`。`master` 跟踪主分支。发布 GitHub Release（含预发行版）时，
从该发布的提交构建并沿用其版本标签，例如 `v0.5.0-alpha.1`，不更新 `master`。Docker 会自动选用对应架构。若镜像是私有的，请先登录 GHCR。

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
  ghcr.io/zhongkechen/rustle-sync-rust:master
```

打开 <http://127.0.0.1:8888/gui/>。管理端口应保持绑定在宿主机的回环地址。
部署的两个版本通过[双向切换验证](docs/development.zh-CN.md#验证本地存储)前，请各自使用独立的数据卷。
同一数据卷一次只能由一个守护进程使用。需要同步的目录可另行挂载，
并给容器的 UID 10001 写权限。两个镜像都可以传入 `hub`、`cli` 等子命令。

### 更多详细文档

- [Python 命令行用法](python/docs/cli.zh-CN.md)：列举、拉取、续传、发布与删除文件。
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
- [贡献指南](CONTRIBUTING.zh-CN.md)介绍 Rust 与 Python 的一致性要求、数据保护和验证方法。

## 许可证

当前源码采用 [Mozilla Public License 2.0](LICENSE)。
