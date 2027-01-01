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

首次使用 Rustle Sync？请从[文档目录](#更多详细文档)查找安装、配置与使用指南。

稳定版 `v0.6.1` 支持 Linux（`x86_64` 与 `aarch64`）及 Apple Silicon macOS（`arm64`）。同步重要数据前请先备份；在不同实现之间测试切换时请使用独立状态卷。

### Docker（Linux `amd64` / `arm64`）

```sh
docker run -d --name rustle-sync \
  -p 127.0.0.1:8888:8888 -p 36481:36481/tcp -p 36481:36481/udp \
  -v rustle-sync-data:/data \
  ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
```

打开 <http://127.0.0.1:8888/gui/>。Web UI 默认无密码，与 macOS 应用一致。管理端口应保持绑定在宿主机回环地址，需要同步的目录可挂载到容器 UID 10001 可写的路径。

### macOS 应用（仅支持 M 系列处理器）

```sh
brew install --cask zhongkechen/tap/rustle-sync
```

如需 **直接下载 `.dmg`**、**Linux 独立二进制**、**PyPI**、**crates.io**、**macOS 应用详情**，或 **守护进程部署** 说明，请参见[安装与部署](docs/installation.zh-CN.md)。

### 创建一个简单共享

1. 打开 Web UI，选择「+ 添加共享 → 新建共享」，填写「本地目录绝对路径」。首次测试请使用空目录，取消勾选「允许非空目录 (force)」，再点击「创建并添加」。在 Docker 中，该路径位于容器内。
2. 打开该共享的「密钥与设置」，点击「复制」取得当前密钥。如果另一台设备只需接收文件，请复制「只读密钥 (RO)」。
3. 在第二台设备上选择「+ 添加共享 → 通过密钥或链接加入」，粘贴密钥，并填写另一处绝对目录。同一局域网可保持勾选「LAN 局域网发现」。

界面中的目录路径位于运行守护进程的主机上。共享类型、已知主机和双节点检查见[创建或加入共享](docs/rustle-sync-usage.zh-CN.md#创建或加入共享)。

## 为什么选择 Rustle Sync

如果你需要可自行审查、无需厂商云账号、并能用共享密钥加入的点对点文件夹同步，可以考虑 Rustle Sync。

- **代码可阅读、可自行运行。** Rustle Sync 以 [MPL-2.0](LICENSE) 开源。Python 实现用于功能验证，[Rust 实现](rust/README.md)适合作为生产守护进程。项目仍在持续增加功能并完善 Rust 实现。
- **无需配对设备即可加入文件夹。** 普通共享密钥决定只读或读写权限。[高级共享](docs/rustle-sync-usage.zh-CN.md#高级共享)支持逐成员审批、授权和撤销。
- **不依赖厂商发现或中继服务器。** 对端可通过局域网或已知地址连接。Tracker 和中继默认关闭，需要时再运行[自托管 Hub](docs/rustle-sync-hub.zh-CN.md)。按文件夹启用的 [BEP 5 DHT](docs/adr/0007-dht-peer-discovery.zh-CN.md) 为可选功能，支持自建引导节点，默认无公共引导节点。
- **可以只保留需要的文件。** 支持忽略规则和 Web UI 选择性下载。Linux 与 macOS 可开启 `.rsls` 占位符，显示尚未下载的文件。
- **可以把密文放在不应解密的主机上。** F 密钥允许该对端保存并转发密文，但不能解密文件夹内容。
- **可以只发送一次文件。** 有有效期的链接可完成一次性传输，无需建立长期共享。
- **可以连接部分现有的 Resilio Sync 标准共享。** 通过已知地址直连对端，可拉取或发布受支持类型的共享文件。
- **当前直连传输为 TCP 和 [uTP v1（BEP 29）](https://www.bittorrent.org/beps/bep_0029.html)。** QUIC 仍在计划中，见 [ADR 0008](docs/adr/0008-quic-direct-transport.zh-CN.md)。完整后量子保护同样处于计划阶段，见 [ADR 0002](docs/adr/0002-hybrid-post-quantum-transport.zh-CN.md) 与 [ADR 0003](docs/adr/0003-encrypted-shares-and-ciphertext-replicas.zh-CN.md)。

若同时比较其他工具：Resilio Sync 为专有软件，默认启用厂商 Tracker 和中继，并支持 TCP 以及 uTP/uTP2/uTP3。Syncthing 以 MPL-2.0 开源，通过设备 ID 加入对端，并默认启用公共发现和中继。Syncthing 支持忽略规则；一次性文件链接和基于占位符的按需下载不在其已文档化的功能范围内。

> **免责声明**
>
> **Rustle Sync** 是独立项目，与 Resilio Sync 的发行方无关联，也未获其背书。提及该产品仅用于标识对比对象及说明互操作性。

## 更多详细文档

从这里查找安装、配置或使用 Rustle Sync 的指南。请使用所部署发布版对应的文档。

### 安装与部署

- [安装与部署](docs/installation.zh-CN.md)：安装已发布版本、启动守护进程，并以服务或容器方式运行。
- [配置指南](docs/configuration.zh-CN.md)：启动文件位置、JSONC 语法、优先级、凭据、校验及示例。
- [启动配置参考](docs/configuration-reference.zh-CN.md)：各字段类型、全新状态默认值、别名及持久化设置。
- [Rust 守护进程指南](rust/README.md)：原生 crate 构建、Hub 与一次性 CLI。

### 使用已运行的节点

- [守护进程日常使用](docs/rustle-sync-usage.zh-CN.md)：创建和加入共享、选择性下载、恢复文件并验证同步。
- [高级共享](docs/rustle-sync-usage.zh-CN.md#高级共享)：邀请、审批和逐成员授权。
- [Hub 指南](docs/rustle-sync-hub.zh-CN.md)：自建 Tracker、中继、DHT 引导和分享链接落地页。

### 自动化

- [CLI 命令参考](docs/cli-reference.zh-CN.md)：共用的 `serve`、`hub` 和一次性命令参数。
- [命令行用法](python/docs/cli.zh-CN.md)：一次性列举、拉取、续传、发布、删除、离线恢复与迁移。
- [管理 HTTP API 参考](docs/management-api.zh-CN.md)：认证、REST 状态查询、配置、共享及传输自动化。
- [Python API](python/docs/python-api.zh-CN.md)：在 Python 程序中使用 Rustle Sync。

### 安全

- [威胁模型](docs/threat-model.zh-CN.md)：资产、信任边界、已发布的保护措施与已知限制。
- [安全策略](SECURITY.zh-CN.md)：受支持的版本，以及如何私下报告漏洞。

### 开发

- [本地开发与测试](docs/development.zh-CN.md)：开发环境、端到端测试和存储验证。
- [贡献指南](CONTRIBUTING.zh-CN.md)：Rust 与 Python 的一致性要求、数据保护和验证方法。
- [架构决策记录](docs/adr/README.zh-CN.md)：本地存储、传输协议、共享、认证与节点发现等设计文档。

## 许可证

当前源码采用 [Mozilla Public License 2.0](LICENSE)。
