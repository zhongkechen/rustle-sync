# 配置指南

[English](configuration.md) | 简体中文

本文属于[文档目录](../README.zh-CN.md#更多详细文档)，说明 `rustle-sync serve` 使用的**启动配置文件**：文件位置、书写方式、与命令行参数的关系，以及如何使修改生效。各字段的类型、全新状态默认值和允许取值仍以[启动配置参考](configuration-reference.zh-CN.md)为准。两页共用同一份字段目录，因此这里不重复字段表。

Rust 与 Python 接受同一套启动对象。仍然存在的差异见[实现说明](#实现说明)。Windows 原生同步尚不是受支持的部署目标。

## 文件位置

只有传入 `--config` 时，`serve` 才会读取配置文件，不会搜索默认路径。打包后的启动器会代为传入该参数：

| 部署方式 | 如何选定文件 |
| --- | --- |
| 交互式 `serve` | `--config` 给出的路径。省略该参数时，使用内置默认值及其他命令行参数。 |
| systemd 单元 | `/etc/rustle-sync/config.json`（见[参考单元](../packaging/linux/rustle-sync.service)） |
| Homebrew formula 服务 | `$(brew --prefix)/etc/rustle-sync-cli/config.json` |
| macOS 应用 | `~/Library/Application Support/Rustle Sync/config.json`。首次启动且文件不存在时会写入带注释的模板。 |
| 官方容器镜像 | `/config/rustle-sync.json` |

每个节点使用独立的配置文件和状态目录。部署路径、端口和权限见[安装与部署](installation.zh-CN.md#端口状态目录与数据目录)。

Hub **不**使用这份 JSON 配置。`rustle-sync hub` 使用命令行参数，见 [Hub 指南](rustle-sync-hub.zh-CN.md)。守护进程通过 `sync_conf_url`（或旧别名 `config_url`）指向 Hub。

## 优先级

从高到低：

1. 显式 `serve` 参数：`--storage`、`--listen`、`--http`（亦接受 `--webui.listen`）、`--interval`、`--max-parallel-peers`，以及 `--link-url`（旧参数 `--link-domain`）。
2. `--config` 文件中的字段。
3. 全新状态卷上的内置默认值。

这些启动字段没有环境变量覆盖层。有两个相关环境值与配置文件分开：

- 省略 `device_name` 且尚无已保存名称时，Rust 使用 `HOSTNAME` 作为初始设备名，否则使用 `Rustle Sync`。Python 使用操作系统主机名。
- Rust 在设置了 `RUSTLE_SYNC_DEBUG` 时等同于 `--verbose`。Python 仅在传入 `--verbose` 时增加日志。

设置经管理界面保存后，已保存的管理设置可以优先于 JSON。见[重载与重启](#重载与重启)。

## 文件语法

文件是带注释的 JSON（JSONC）：

- 行注释以 `//` 开始，直到行尾。
- 块注释使用 `/* ... */`。不支持嵌套块注释。
- JSON 字符串中的注释标记按普通字符处理。
- 不允许尾随逗号。
- 根值必须是 JSON 对象。数组、字符串或其他根值无法通过校验。
- 使用 JSON 布尔值（`true` / `false`）和 JSON 数字。`"true"` 或 `"36481"` 这类带引号的替代值会被拒绝。
- 不用的可选字段应省略，不要设为 `null`。
- 重复的对象键不会被拒绝，后出现的值生效。不要依赖这一行为。同时设置同一别名的两种拼写（`link_url` 与 `link_domain`、`sync_conf_url` 与 `config_url`、`password_hash` 与 `password_hash_unified`，或同一共享上的 `use_dht` 与 `search_dht`）会被拒绝。

编码遵循 [CLI 文本规则](cli-reference.zh-CN.md#文本编码)：严格 UTF-8，允许文件开头有一个 UTF-8 BOM，换行可为 LF 或 CRLF。UTF-16 和无效 UTF-8 会被拒绝，包括注释中的无效字节。

## 顶层结构

该对象是一组扁平的守护进程选项，外加少量嵌套对象。未知字段名（包括嵌套字段）会被拒绝，并报告字段路径。

| 部分 | 作用 | 字段表 |
| --- | --- | --- |
| 核心路径与名称 | `storage_path`、`directory_root`、设备名与默认目录、共享链接落地页 | [核心、路径与本地设置](configuration-reference.zh-CN.md#核心路径与本地设置) |
| 监听、传输与扫描 | 对端绑定地址和端口、协议、扫描间隔、POSIX 模式、归档保留 | [对等连接、传输与扫描](configuration-reference.zh-CN.md#对等连接传输与扫描) |
| 发现与 NAT | LAN、DHT、Tracker、Relay、UPnP | [LAN、DHT、Tracker、Relay 与 NAT](configuration-reference.zh-CN.md#landhttrackerrelay-与-nat) |

| 带宽 | 初始 `download_limit` 与 `upload_limit`，单位 KiB/s | [带宽与计划](configuration-reference.zh-CN.md#带宽与计划) |
| 新共享默认值 | `folder_defaults` 与旧的 `folder_config` | [新建共享及静态端点默认值](configuration-reference.zh-CN.md#新建共享及静态端点默认值) |
| 启动共享与关联设备 | `shared_folders`、`master_secret`、`identity` 及相关键 | [已知密钥共享及设备关联初始化](configuration-reference.zh-CN.md#已知密钥共享及设备关联初始化) |
| 管理 | `webui` 监听、TLS 与凭据 | [管理 Web UI 与 API](configuration-reference.zh-CN.md#管理-web-ui-与-api) |

每周限速规则**不是**启动 JSON 字段，请在设置界面配置，见[运行时限速与每周计划](configuration-reference.zh-CN.md#运行时限速与每周计划)。`.sync/IgnoreList` 等共享本地文件也不属于此文件，见[共享目录内的文件及安全](configuration-reference.zh-CN.md#共享目录内的文件及安全)。

两种实现都接受这些表中的每一个键。结构校验检查 JSON 类型和整数位宽。启动时再应用更窄的范围（例如 `max_parallel_peers` 为 1–16，`posix_fs_acl_mode` 为 0–2）。

## 声明共享

交互式节点通常在 Web UI 中创建或加入共享。无人值守节点可在 `shared_folders` 中列出尚未登记的共享。每一项都需要 `dir` 和 `secret`。可选键包括 `known_hosts`、`search_lan`、`use_dht`（别名 `search_dht`）、`use_tracker`、`use_relay_server`（不是 `use_relay`）、`overwrite_changes`、`use_sync_trash`、`selective_sync` 和 `enable_placeholders`。

`shared_folders` 是一次性初始化列表，不是持续下发的期望状态。共享写入状态目录后，之后从文件中省略该项不会删除该共享。调整已有共享请用 Web UI 或管理 API。

关联设备初始化使用 `master_secret`、`identity`、`master_hosts` 以及 `master_*` 偏好键。已有注册不会在重启时重建。

先创建目录。启动配置可以登记已有文件的目录；建议先用空目录验证，并在使用真实数据前核对密钥权限。路径必须位于 `directory_root` 之内。

## 凭据

请把配置文件当作凭据存储。其中可能包含：

- `shared_folders[].secret` 和 `master_secret` 中的共享密钥
- `webui.password`、`webui.password_hash`、`webui.password_hash_unified`、`webui.password_hash_salt_unified` 和 `webui.api_key`
- `webui.ssl_private_key` 中的 TLS 私钥路径

配置文件仅允许服务账户与管理员读取。不要提交真实密钥，不要把它们放进进程参数，也不要把 `--print-config` 输出粘贴到 Issue。状态副本也可能包含可读取的密钥，见[威胁模型](threat-model.zh-CN.md)。管理端口绑定非回环地址时，必须配置带密码的 `webui.login`，或配置 `webui.api_key`。官方容器镜像除外。远程管理应使用 TLS 或受控隧道。

`--dump-sample-config` 会在注释中写出空的凭据占位符。在填入私有值之前，请保持这些字段为注释状态。

## 校验与错误

两种实现都在打开状态目录**之前**校验启动 JSON。失败时以状态码 1 退出，并在标准错误输出消息。常见消息包括：

- `Invalid UTF-8 startup configuration file`
- `Invalid startup JSON configuration`（语法错误、尾随逗号、未结束的注释）
- `Unknown startup configuration field config.…`
- `Invalid startup configuration field config.…: expected …`
- 别名成对出现时的 `Invalid startup configuration field config.…: duplicates …`
- `Invalid startup configuration field config.shared_folders[0].dir: required`

`--print-config` 检查编码、JSONC 语法、类型、未知字段、别名以及共享必填键。它**不会**应用全部启动范围，也不会打开路径、测试共享密钥或绑定监听。文件可以通过 `--print-config`，但仍可能在守护进程启动时失败，例如 `"posix_fs_acl_mode": 3` 或 `"max_parallel_peers": 99`。

实际启动还会检查取值范围、路径、认证、证书和网络绑定。此校验只针对启动文件，不涉及已保存的共享状态或下载的 Hub `sync.conf`。

## 示例与打印工具

```sh
rustle-sync serve --dump-sample-config > config.jsonc
rustle-sync serve --config config.jsonc --print-config
```

`--dump-sample-config` 输出带注释的模板后退出。模板中的多数值是注释掉的建议覆盖值，并不一定是默认值。取消全部注释后，示例是空对象 `{}`。

`--print-config` 去掉注释、校验结构并打印标准 JSON。未传入 `--config` 时打印 `{}`。输出是去掉注释后的文件内容，不是实际默认值、合并持久化设置后的视图，也不是守护进程启动测试。输出可能包含凭据。

相关 `serve` 参数见 [CLI 命令参考](cli-reference.zh-CN.md#持续同步守护进程serve)。

## 重载与重启

守护进程不会监视配置文件，也不会在收到 SIGHUP 时重新加载。修改文件后请重启进程（或在 macOS 菜单栏选择 **Restart Daemon**）。

部分值在首次使用后会持久保存。已保存的设备名、上传/下载限速、归档保留、共享和文件默认目录、一次性传输有效期及每周计划在重启后仍然有效。Rust 会在全新状态卷上初始化并保存启动设置；Python 在通过管理界面保存设置之前，可能继续使用 JSON 默认值。两端都应通过 Web UI 或 `GET`/`PATCH /api/v2/client/settings` 修改这些值。不要为应用配置而删除状态卷。

共享偏好和暂停状态可在守护进程运行时修改。远端 Hub 的 `sync.conf` 可在运行中刷新；省略 `sync_conf_url` 可关闭该获取。其他大多数启动选项，包括监听地址、`webui`、`posix_fs_acl_mode` 和 `max_parallel_peers`，需要正常重启后生效。

## 带注释的示例

请替换占位路径、地址和密钥。先创建目录。除非已配置认证、TLS 和受控网络，否则管理界面保持回环监听。

### 最小配置

足以固定状态目录、限制管理界面可浏览范围，并把两个监听都放在回环地址：

```json
{
  "storage_path": "/path/to/state",
  "directory_root": "/path/to/shares",
  "listening_address": "127.0.0.1",
  "listening_port": 36481,
  "webui": { "listen": "127.0.0.1:8888" }
}
```

空对象 `{}` 也合法，并使用内置默认值，包括对端监听 `0.0.0.0` 以及自动选择的端口。

### 典型自托管节点

使用 JSONC 注释、固定对端端口、保持局域网发现开启、配置管理凭据（部分部署随后会通过隧道发布界面），并且不使用 Hub：

```jsonc
{
  // 私有状态目录，以及该守护进程允许管理的目录树。
  "storage_path": "/var/lib/rustle-sync",
  "directory_root": "/srv/rustle-sync",
  "device_name": "office-node",

  "listening_address": "0.0.0.0",
  "listening_port": 36481,
  "lan_discovery": true,
  "enable_dht": false,

  "folder_rescan_interval": 600,
  "download_limit": 0,
  "upload_limit": 0,
  "posix_fs_acl_mode": 0,

  "webui": {
    "listen": "127.0.0.1:8888",
    "login": "admin",
    "password": "replace-with-a-private-password"
  }
}
```

可在 Web UI 中添加共享，或按[在启动时加入共享](installation.zh-CN.md#在启动时加入共享)合并 `shared_folders` 片段。

### Hub 客户端

按 [Hub 指南](rustle-sync-hub.zh-CN.md)启动 Hub。需要从该 Hub 获取 Tracker 和 Relay 端点的守护进程可使用如下启动 JSON。在你启用之前，各共享不会使用 Tracker 和 Relay；可在这里作为新共享默认值启用，或稍后在 Web UI 中启用：

```jsonc
{
  "storage_path": "/var/lib/rustle-sync",
  "directory_root": "/srv/rustle-sync",
  "listening_address": "0.0.0.0",
  "listening_port": 36481,

  // Hub 配置监听对外发布时，优先使用 HTTPS。
  "sync_conf_url": "https://hub.example.com/sync.conf",
  "config_refresh_interval": 3600,
  "link_url": "https://hub.example.com/link",

  "folder_defaults": {
    "use_tracker": true,
    "use_relay": true,
    "use_dht": false
  },

  "webui": { "listen": "127.0.0.1:8888" }
}
```

也可以用顶层 `trackers` 和 `relays` 直接列出 Tracker 与 Relay 端点，代替或补充 `sync_conf_url`。公告地址和 Compose 见 [Hub 指南](rustle-sync-hub.zh-CN.md)。

## 实现说明

启动字段集合是共用的。下列仍然存在的差异已在参考文档或代码中体现：

| 主题 | Python | Rust |
| --- | --- | --- |
| 初始 `device_name` | 操作系统主机名 | 若设置了 `HOSTNAME` 则使用它，否则为 `Rustle Sync` |
| 全新状态卷上的设置 | 在通过管理界面保存之前，可能继续使用 JSON 默认值 | 在全新状态卷上初始化并保存启动设置 |
| `config_refresh_interval` 为 `0` | 停止获取 Hub 配置 | 仍会获取，后备间隔至少 1 秒；双方都禁用远端配置时应省略 `sync_conf_url` |
| `dht_query_timeout` | 正数超时，单位秒 | 相同，且上限为 86400 |
| `--verbose` | 仅命令行参数 | 命令行参数，或已设置的 `RUSTLE_SYNC_DEBUG` |
| 管理请求工作线程 | 最多同时接受 64 个管理连接 | 相同的连接上限，并且最多同时处理 16 个应用请求 |
| `NaN` 等非有限 JSON 数字 | 先解析，再按非数字字段拒绝 | 按无效 JSON 拒绝 |

不要依赖最后一行。只写入有限的 JSON 数字。

## 相关文档

- [启动配置参考](configuration-reference.zh-CN.md)
- [安装与部署](installation.zh-CN.md)
- [CLI 命令参考](cli-reference.zh-CN.md)
- [Hub 指南](rustle-sync-hub.zh-CN.md)
- [威胁模型](threat-model.zh-CN.md)
- [文档目录](../README.zh-CN.md#更多详细文档)

[返回文档目录](../README.zh-CN.md#更多详细文档)
