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

## 项目概述

Rustle Sync 是一个完全开源的点对点（P2P）文件同步工具。它能在多台设备之间同步文件夹，无需中心服务器或云盘账号，还可以通过支持 10 种语言的内置网页界面配置和管理同步。

![Rustle Sync 演示：创建加密共享、复制密钥、在另一台设备粘贴加入并完成同步](docs/assets/demo-zh.gif)

- **轻松创建和加入共享。** 选择目录即可生成共享密钥；在其他设备上粘贴密钥并选择本地目录即可加入，无需单独配对设备。密钥决定只读或读写权限。
- **临时发文件。** 生成一个会过期的链接，不用为一次传输建立长期共享。
- **断点续传。** 传输中断后可继续，甚至可从拥有相同文件版本的其他设备续传。
- **选择性同步。** 只同步需要的文件，也可保存无法解密的密文副本，或在开启归档后恢复旧版本。
- **跨网络同步。** 在局域网自动发现对端，或自建发现与中继服务，在无法直连时继续传输。
- **与 Resilio Sync 的部分标准共享互操作。** 通过已知地址直连对端，拉取或发布文件。

## 快速开始

首次使用 Rustle Sync？请从[用户手册](docs/user-manual.zh-CN.md)查找安装、配置与使用指南。

稳定版 `v0.6.1` 支持 Linux（`x86_64` 与 `aarch64`）及 Apple Silicon macOS（`arm64`）。同步重要数据前请先备份；在不同实现之间测试切换时请使用独立状态卷。

### Docker（Linux `amd64` / `arm64`）

```sh
install -d -m 700 rustle-config &&
  printf '{"webui":{"login":"admin","password":"%s"}}\n' "$(openssl rand -hex 24)" > rustle-config/rustle-sync.json &&
  chmod 0644 rustle-config/rustle-sync.json &&
  docker run -d --name rustle-sync \
    -p 127.0.0.1:8888:8888 -p 36481:36481/tcp -p 36481:36481/udp \
    -v rustle-sync-data:/data \
    --mount "type=bind,src=$PWD/rustle-config/rustle-sync.json,dst=/config/rustle-sync.json,readonly" \
    ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
```

打开 <http://127.0.0.1:8888/gui/>，使用用户名 `admin` 和 `rustle-config/rustle-sync.json` 中生成的密码登录。管理端口应保持绑定在宿主机回环地址，需要同步的目录可挂载到容器 UID 10001 可写的路径。

### Docker Compose（Linux `amd64` / `arm64`）

把[安装与部署 — Docker Compose](docs/installation.zh-CN.md#docker-compose)中的示例保存为 `compose.yaml`，按该节说明创建配置文件和 `shares/` 目录，然后执行 `docker compose up -d`。示例使用 Rust `v0.6.1` 镜像，用命名卷持久化 `/data`，发布同步端口 `36481/tcp` 与 `36481/udp`，并把管理界面保持在 `127.0.0.1:8888`。自托管 Hub 见 [Hub Docker Compose](docs/rustle-sync-hub.zh-CN.md#docker-compose)。不要使用 `v0.6.0`。

### macOS 应用（仅支持 M 系列处理器）

```sh
brew install --cask zhongkechen/tap/rustle-sync
```

如需 **直接下载 `.dmg`**、**Linux 独立二进制**、**PyPI**、**crates.io**、**macOS 应用详情**、**Docker Compose**，或 **守护进程部署** 说明，请参见[安装与部署](docs/installation.zh-CN.md)、[守护进程 Docker Compose](docs/installation.zh-CN.md#docker-compose)和 [Hub Docker Compose](docs/rustle-sync-hub.zh-CN.md#docker-compose)。

## 设计对比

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

## 更多详细文档

### 使用指南

- [用户手册](docs/user-manual.zh-CN.md)：安装、配置、日常使用、Hub、CLI、API 与安全文档的索引。
- [安装与部署](docs/installation.zh-CN.md)：Linux 独立二进制、macOS 应用详情、Homebrew、PyPI、crates.io、守护进程模式、systemd、[Docker Compose](docs/installation.zh-CN.md#docker-compose)、端口、备份与排查。
- [配置指南](docs/configuration.zh-CN.md)：启动文件位置、JSONC 语法、优先级、凭据、校验及带注释示例。
- [启动配置参考](docs/configuration-reference.zh-CN.md)：各字段类型、全新状态默认值、别名及持久化设置。
- [守护进程日常使用](docs/rustle-sync-usage.zh-CN.md)：创建和加入共享、选择性下载、恢复文件和双节点验证。
- [高级共享](docs/rustle-sync-usage.zh-CN.md#高级共享)：邀请、审批和逐成员授权。
- [Hub 指南](docs/rustle-sync-hub.zh-CN.md)：自建 Tracker、中继、DHT 引导、分享链接落地页，以及 [Docker Compose](docs/rustle-sync-hub.zh-CN.md#docker-compose)。
- [命令行用法](python/docs/cli.zh-CN.md)：Rust 与 Python 共用的 `cli`、`decrypt` 和 `migrate` 命令（列举、拉取、续传、发布、删除、F 副本离线恢复与状态迁移）。
- [API 参考](docs/management-api.zh-CN.md)：管理 HTTP API（认证、REST 状态查询、配置、共享及传输自动化）以及 Python Client API。
- [威胁模型](docs/threat-model.zh-CN.md)：资产、信任边界、已发布的保护措施与已知限制。
- [安全策略](SECURITY.zh-CN.md)：受支持的版本，以及如何私下报告漏洞。

### 开发与贡献

- [本地开发与测试](docs/development.zh-CN.md)：开发环境、端到端测试和存储验证。
- [贡献指南](CONTRIBUTING.zh-CN.md)：Rust 与 Python 的一致性要求、数据保护和验证方法。
- [架构决策记录（ADR）](docs/adr/README.zh-CN.md)：本地存储、传输协议、后量子共享、认证与节点发现等设计文档索引。

## 许可证

当前源码采用 [Mozilla Public License 2.0](LICENSE)。
