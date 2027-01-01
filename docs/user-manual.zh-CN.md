# Rustle Sync 用户手册

[English](user-manual.md) | 简体中文

如果你希望使用 Rustle Sync 同步自己的文件，请从这里开始。除非另有说明，命令和 Web UI 均适用于两种实现。使用指定发布版时，请以该版本的[发布说明](https://github.com/zhongkechen/rustle-sync/releases)与文档为准，不要将开发分支的功能列表视为已发布功能。

## 选择安装方式

各设备尽量选择同一个已发布版本。生产环境推荐 Rust 实现；Python 实现也提供守护进程、Web UI、Hub 和一次性 CLI，适合脚本调用。两端共用 v1 SQLite 基础格式，但将已停止的节点切换到另一实现之前，必须先对实际部署版本[验证双向切换](development.zh-CN.md#验证本地存储)。切勿让两个守护进程同时使用同一状态卷。

| 运行环境 | 安装方式 |
| --- | --- |
| Linux AMD64 / ARM64，无需开发工具 | [Rust 独立二进制](../README.zh-CN.md#linux-独立二进制推荐)（推荐） |
| Apple Silicon Mac 桌面 | [macOS 应用及内置 CLI](../README.zh-CN.md#macos-应用仅支持-m-系列处理器) |
| Linux/macOS，使用 Python | [Python 3.13+ / PyPI](../README.zh-CN.md#python-包pypi) |
| 自行编译原生程序 | [crates.io](../README.zh-CN.md#rust-包cratesio) 或[源码构建](development.zh-CN.md#开发入口) |
| Linux 容器 | [带版本标签的 GHCR 镜像](../README.zh-CN.md#dockerlinux-amd64--arm64) 与 [Docker Compose](rustle-sync-daemon.zh-CN.md#docker-compose) |
| Homebrew | [项目 tap](https://github.com/zhongkechen/homebrew-tap) 提供稳定版，包括适用于 Apple Silicon 的菜单栏应用 cask，以及适用于 macOS 和 Linux 的独立 Rust CLI formula。 |
| Windows | 原生支持仍在[单独跟踪](https://github.com/zhongkechen/rustle-sync/issues/109)，目前尚非受支持的部署目标 |

下载压缩包后先校验配套 SHA-256，再运行 `rustle-sync --version` 确认安装。若安装了 macOS 应用，可从菜单栏打开 Web UI，或用绝对路径调用内置程序。对于预发布版及实验功能，先用独立测试数据验证所需流程。

## 首次同步

在配置跨网络连接或使用真实资料前，先在本机同步一份普通文件。在 Linux 或 macOS 上选取安装好的程序，打开两个终端运行守护进程。以下命令使用**全新、可丢弃**的状态目录、不同端口和回环地址：

```sh
# 终端 A
A_STATE=$(mktemp -d)
A_SHARE=$(mktemp -d)
printf 'Choose this share directory: %s\n' "$A_SHARE"
rustle-sync serve --storage "$A_STATE" --listen 127.0.0.1:36481 --http 127.0.0.1:8888
```

```sh
# 终端 B
B_STATE=$(mktemp -d)
B_SHARE=$(mktemp -d)
printf 'Choose this share directory: %s\n' "$B_SHARE"
rustle-sync serve --storage "$B_STATE" --listen 127.0.0.1:36482 --http 127.0.0.1:8889
```

1. 打开[节点 A](http://127.0.0.1:8888/gui/)和[节点 B](http://127.0.0.1:8889/gui/)。在 A 上选择输出的 A 目录创建普通 A/B（v2）共享，在密钥与设置中复制只读 B 密钥。
2. 在 B 上使用该密钥加入，选择输出的 B 目录，将 `127.0.0.1:36481` 添加为已知主机。管理 HTTP 端口**不是**对端同步端口。
3. 在第三个终端使用实际打印的目录（替换以下占位路径）：

   ```sh
   printf 'first sync\n' > /path/to/A/demo.txt
   # B 的文件列表显示已下载后：
   cmp /path/to/A/demo.txt /path/to/B/demo.txt
   ```

   `cmp` 无输出且退出码为零，说明字节完全一致。若对端离线，核对已知主机及监听端口；若文件缺失，检查共享范围、权限、选择性模式和诊断界面。
4. 正常停止两个守护进程（在各自终端按 Ctrl-C）。仅清理本次新建的临时目录，不要将删除真实状态或共享目录作为排查手段。

进一步操作参见[创建或加入共享](rustle-sync-usage.zh-CN.md#创建或加入共享)和[用两个本地节点验证同步](rustle-sync-usage.zh-CN.md#用两个本地节点验证同步)。

## 部署与配置

- [守护进程与 systemd](rustle-sync-daemon.zh-CN.md#linux-独立二进制与-systemd)：使用专用非 root 服务账户与私有持久状态目录。
- [容器部署](rustle-sync-daemon.zh-CN.md#docker-compose)：持久化 `/data`，只读挂载配置，仅授予 UID 10001 对所需共享目录的权限，并把管理端口保持在宿主机回环地址。较短的 `docker run` 写法见 [README 快速开始](../README.zh-CN.md#dockerlinux-amd64--arm64)。
- [启动 JSON 与校验](rustle-sync-daemon.zh-CN.md#启动配置)：用 `serve --dump-sample-config` 生成带注释的模板，用 `serve --config config.json --print-config` 校验；不要记录包含凭据的输出。显式启动命令行选项覆盖 JSON，已经持久保存的共享设置通过 Web UI 或 API 管理。
- [启动配置完整字段参考](configuration-reference.zh-CN.md)：类型、全新状态默认值、启动与持久化设置、别名及安全说明。
- [远程管理及对端发现](rustle-sync-daemon.zh-CN.md#选择对端连接方式)：管理界面保持回环监听并通过 SSH 隧道访问，或显式配置认证及 TLS。保护状态和配置，限制 `directory_root` 到服务应管理的目录。
- [自托管 Hub](rustle-sync-hub.zh-CN.md)：直接连接不足时，可分别配置 Tracker、中继和 HTTP 发现，并在每个共享上按需开启。
- [威胁模型](threat-model.zh-CN.md)：当前版本保护什么、不保护什么，以及部署加固建议。请按[安全策略](../SECURITY.zh-CN.md)私下报告漏洞。

| 监听服务 | 常用端口 | 开放范围 |
| --- | --- | --- |
| 同步 | TCP/UDP 36481 | 预期对端可达 |
| 局域网发现 | UDP 3838 | 仅局域网 |
| 管理 | TCP 8888 | 默认回环；远程访问使用受控隧道 |
| 可选 Hub Tracker 与中继 | TCP 3000 / 3001；Tracker 也可用 UDP | 仅预期对端 |
| 可选 Hub 配置及链接页 | TCP 8080 | 配置使用方；如需公开，仅通过 HTTPS 发布落地页 |
| 可选 DHT 引导 | UDP 6881（示例） | 仅显式启用时，参见[DHT 的利弊](adr/0007-dht-peer-discovery.zh-CN.md) |

实际端口取决于配置；无需在公网开放所有这些端口。

## 日常操作

| 操作 | 对应指南 |
| --- | --- |
| 创建或加入共享、选择密钥、查看对端 | [普通共享](rustle-sync-usage.zh-CN.md#创建或加入共享) |
| 审批成员或撤销访问权限 | [高级共享](rustle-sync-usage.zh-CN.md#高级共享) |
| 关联自己的设备 | [我的设备](rustle-sync-usage.zh-CN.md#在关联设备上自动添加文件夹) |
| 选择文件、移除本地副本、使用占位符、存储密文 | [各节点保留的内容](rustle-sync-usage.zh-CN.md#决定每个节点保留什么) |
| 暂停、恢复、限速、分片续传 | [状态](rustle-sync-usage.zh-CN.md#查看状态暂停和恢复)和[传输设置](rustle-sync-usage.zh-CN.md#扫描限速和多来源续传) |
| 一次性发送文件、归档历史版本及恢复 | [文件发送及归档](rustle-sync-usage.zh-CN.md#文件发送归档与恢复)和[离线 F 恢复](../python/docs/cli.zh-CN.md#从加密副本离线恢复) |
| 自动化一次性列举、拉取、续传、发布及删除 | [CLI 命令参考](cli-reference.zh-CN.md)、[共用 CLI 指南](../python/docs/cli.zh-CN.md) |
| 导入已停止客户端的数据 | [迁移](../python/docs/cli.zh-CN.md#迁移已停止客户端的状态) |
| 排查问题或自动化管理 | [诊断](rustle-sync-usage.zh-CN.md#状态与诊断)、[管理 HTTP API](management-api.zh-CN.md#管理-http-api)、[Python API](management-api.zh-CN.md#python-api) |

## 安全备份与升级

同步不是备份：有写权限的节点删除文件可能传播到其他对端。请为重要文件和完整状态卷保留独立、可回溯版本的备份。共享根目录的 `.sync` 元数据（包括 `.sync/ID`）应随共享一起保留；不要只把身份标记复制到替换目录。

升级前正常停止守护进程（如 systemd 服务、应用或容器），在停止期间制作配置文件、私有状态目录和全部受管理文件及副本元数据的一致备份。像保护凭据一样保护状态副本。通过所选渠道安装对应版本并校验程序版本，使用原状态与挂载路径重新启动。确认设备身份、共享状态、对端连接以及文件内容后，再用于重要数据。如需回滚，先停止新版本，使用升级前对应备份，而不是假定可直接降级。

若共享报告根目录无法访问或已被替换，请恢复原挂载，不要生成新的标记或删除状态。如果有意移动目录，应先确认文件内容完整，再显式重新连接共享。参见[挂载丢失保护](rustle-sync-daemon.zh-CN.md)与[问题排查](rustle-sync-usage.zh-CN.md#排查与报告同步问题)。
