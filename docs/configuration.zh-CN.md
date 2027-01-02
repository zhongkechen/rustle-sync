# 配置指南

[English](configuration.md) | 简体中文

本文属于[文档目录](../README.zh-CN.md#更多详细文档)，说明 `rustle-sync serve` 使用的**启动配置文件**：文件位置、书写方式、与命令行参数的关系，以及如何使修改生效。[配置字段表](#配置字段表)列出各字段的类型、全新状态默认值和允许取值；已有设置可能优先于启动 JSON。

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
| 核心路径与名称 | `storage_path`、`directory_root`、设备名与默认目录、共享链接落地页 | [核心、路径与本地设置](#核心路径与本地设置) |
| 监听、传输与扫描 | 对端绑定地址和端口、协议、扫描间隔、POSIX 模式、归档保留 | [对等连接、传输与扫描](#对等连接传输与扫描) |
| 发现与 NAT | LAN、DHT、Tracker、Relay、UPnP | [LAN、DHT、Tracker、Relay 与 NAT](#landhttrackerrelay-与-nat) |
| 带宽 | 初始 `download_limit` 与 `upload_limit`，单位 KiB/s | [带宽与计划](#带宽与计划) |
| 新共享默认值 | `folder_defaults` 与旧的 `folder_config` | [新建共享及静态端点默认值](#新建共享及静态端点默认值) |
| 启动共享与关联设备 | `shared_folders`、`master_secret`、`identity` 及相关键 | [已知密钥共享及设备关联初始化](#已知密钥共享及设备关联初始化) |
| 管理 | `webui` 监听、TLS 与凭据 | [管理 Web UI 与 API](#管理-web-ui-与-api) |

每周限速规则**不是**启动 JSON 字段，请在设置界面配置，见[运行时限速与每周计划](#运行时限速与每周计划)。`.sync/IgnoreList` 等共享本地文件也不属于此文件，见[共享目录内的文件及安全](#共享目录内的文件及安全)。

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

实际启动还会检查取值范围、密钥、路径、认证、证书和网络绑定。此校验只针对启动文件，不涉及已保存的共享状态或下载的 Hub `sync.conf`。

## 示例与打印工具

```sh
rustle-sync serve --dump-sample-config > config.jsonc
rustle-sync serve --config config.jsonc --print-config
```

`--dump-sample-config` 输出带注释的模板后退出。模板中的多数值是注释掉的建议覆盖值，并不一定是默认值。取消全部注释后，示例是空对象 `{}`。

`--print-config` 去掉注释、校验结构并打印标准 JSON。未传入 `--config` 时打印 `{}`。输出是去掉注释后的文件内容，不是实际默认值、合并持久化设置后的视图，也不是守护进程启动测试。输出可能包含凭据；请使用可丢弃的测试配置进行验证。

相关 `serve` 参数见 [CLI 命令参考](cli-reference.zh-CN.md#持续同步守护进程serve)。

## 重载与重启

守护进程不会监视配置文件，也不会在收到 SIGHUP 时重新加载。修改文件后请重启进程（或在 macOS 菜单栏选择 **Restart Daemon**）。

部分值在首次使用后会持久保存。已保存的设备名、上传/下载限速、归档保留、共享和文件默认目录、一次性传输有效期及每周计划在重启后仍然有效。Rust 会在全新状态卷上初始化并保存启动设置；Python 在通过管理界面保存设置之前，可能继续使用 JSON 默认值。两端都应通过 Web UI 或 `GET`/`PATCH /api/v2/client/settings` 查看或修改这些值。不要为应用配置而删除状态卷。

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

### 隔离测试配置

先建立目录，每个测试节点使用独立状态目录，关闭 LAN 和 DHT 自动发现，并将两个监听端口限制在回环地址：

```json
{
  "storage_path": "/path/to/state",
  "directory_root": "/path/to/shares",
  "listening_address": "127.0.0.1",
  "listening_port": 36481,
  "lan_discovery": false,
  "enable_dht": false,
  "folder_rescan_interval": 30,
  "webui": {"listen": "127.0.0.1:8888"}
}
```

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

## 配置字段表

类型：`bool` 为 JSON 布尔值；`u8/u16/u32/u64` 为结构验证所要求的对应位宽无符号整数（启动时可能有更严格范围）；`number` 为有限 JSON 数值；`string[]` 为字符串数组；`endpoint[]` 为 host:port 字符串或含 `addr` 和/或 `addr6` 字符串的对象数组（如 `{"addr": "192.0.2.10:3000", "addr6": "[2001:db8::10]:3000"}`）。实际配置使用自己网络的可达地址，勿直接使用保留示例地址。

### 核心、路径与本地设置

| 字段 | JSON 类型 | 默认值 | 行为 |
| --- | --- | --- | --- |
| `storage_path` | `string` | .rustle-sync | 状态目录；相对路径以进程工作目录为准。禁止两个进程同时使用；--storage 优先。 |
| `directory_root` | `string` | / | 限制管理界面浏览及选择目录；请指定已有且仅包含允许管理数据的目录。 |
| `device_name` | `string` | 随主机 | 首次设备名：Python 取主机名，Rust 取 HOSTNAME 环境变量，否则为 Rustle Sync。已保存的名称优先。 |
| `folders_storage_path` | `string` | 工作目录 | 首次共享建议位置，并非安全边界；已有设置优先。 |
| `files_default_path` | `string` | folders_storage_path | 一次性传输的初始接收目录；已有设置优先。 |
| `link_url` | `string` | 未设置 | 浏览器共享链接的 HTTP(S) 落地页地址；--link-url 优先；Hub 可托管落地页。 |
| `link_domain` | `string` | 未设置 | link_url 的旧别名；纯主机名使用 HTTPS 与 /link；勿同时设置两种拼写。 |

### 对等连接、传输与扫描

| 字段 | JSON 类型 | 默认值 | 行为 |
| --- | --- | --- | --- |
| `listening_address` | `string` | 0.0.0.0 | 对等监听地址；启用 IPv6 且 IPv4 地址未指定时尝试双栈；--listen 同时覆盖地址与端口。 |
| `listening_port` | `u16` | 0 | TCP 对等端口；0 表示自动分配。无人值守应明确指定固定端口；uTP 可能绑定不同 UDP 端口。 |
| `bind_interface` | `string` | 未设置 | 按名称或地址选择 LAN 接口；自动选择时应省略，不要取消空字符串示例的注释。 |
| `enable_ipv6` | `bool` | true | 在支持的环境启用双栈监听与 IPv6 发现。 |
| `enable_utp` | `bool` | true | 当 tunnel_protocols 或 tracker_protocols 允许时启用 uTP；TCP 监听独立。 |
| `tunnel_protocols` | `string or string[]` | tcp, utp, relay | 允许的隧道传输；字符串支持逗号、分号分隔；隔离测试时应明确列表。 |
| `tracker_protocols` | `string or string[]` | utp, tcp | 允许的 Tracker 传输；列表语法同 tunnel_protocols。 |
| `tunnel_compress_stream` | `bool` | false | 仅当所有接收端支持压缩帧时启用发送压缩；不协商，也不会自动回退未压缩。 |
| `tunnel_compress_delay_size` | `u64` | 102400 | 隧道压缩批处理的正数阈值，单位字节。 |
| `tunnel_compress_delay_time` | `u64` | 10000 | 压缩批处理延迟，单位微秒（10000 = 10 ms）。 |
| `max_parallel_peers` | `u64` | 10 | 单共享并行外连 1–16 个对端；不是成员列表或全部入站连接的上限；--max-parallel-peers 优先。 |
| `sync_max_time_diff` | `u64` | 0 | 允许的对端时钟偏差，单位秒；0 表示关闭检查。 |
| `folder_rescan_interval` | `number` | 600 | 周期扫描间隔（秒，0.1–86400）；--interval 优先；启用通知可提早扫描。 |
| `enable_file_system_notifications` | `bool` | true | 可用时使用文件系统通知；周期扫描仍作为后备。Windows 已有只请求扫描的原生递归通知适配器，但尚未启用 Windows 守护进程。 |
| `ignore_symlinks` | `bool` | false | 忽略符号链接条目，而非同步受支持的链接表示。 |
| `sync_extended_attributes` | `bool` | true | 开关扩展属性处理；属性名仍须符合共享 StreamsList 规则。示例中的 false 是覆盖值，不是默认值。 |
| `posix_fs_acl_mode` | `u8` | 0 | 0：只同步权限位；1：按数字 UID/GID；2：解析名称。请参见守护进程指南中的所有者/组安全警告。 |
| `sync_trash_ttl` | `u64` | 30 | 归档保留天数（0–2147483647）；已保存设置优先。0 表示不按时间清理；归档不能作为唯一备份。 |
| `share_file_ttl` | `u64` | 259200 | 默认一次性传输有效期（秒），0–31536000；0 表示不过期；已保存设置优先。 |
| `transfer_job_verify_downloaded_files` | `bool` | true | 验证一次性传输下载结果；除非充分理解校验取舍，否则保留开启。 |

### LAN、DHT、Tracker、Relay 与 NAT

| 字段 | JSON 类型 | 默认值 | 行为 |
| --- | --- | --- | --- |
| `lan_discovery` | `bool` | true | LAN 发现总开关；每个共享还需 search_lan。 |
| `lan_discovery_mode` | `u8` | 3 | 0 关闭，1 组播，2 广播，3 两者；优先于 folder_defaults.lan_discovery_mode。 |
| `lan_port` | `u16` | 3838 | LAN 发现 UDP 端口（1–65535）；同一 LAN 对端应使用相同值。 |
| `lan_group` | `IPv4` | 239.192.0.0 | IPv4 组播组；LAN 对端需协调。 |
| `lan_group6` | `IPv6` | ff08::f:5f:1c:6f | 启用 IPv6 时的组播组；LAN 对端需协调。 |
| `enable_dht` | `bool` | true | DHT 引擎总开关；不会自动为每个共享开启。 |
| `use_dht` | `bool` | false | 旧的共享初始偏好；folder_defaults.use_dht 优先。 |
| `dht_port` | `u16` | 未设置 | 省略时可复用活动的 uTP UDP socket，否则自动绑定；0 明确请求自动分配独立端口；指定值可与实际 uTP 端口相同。 |
| `dht_refresh_interval` | `number` | 180 | DHT 刷新间隔（秒，0.1–86400）。 |
| `dht_query_timeout` | `number` | 2 | DHT 查询正数超时（秒）；Rust 上限 86400（建议合理短超时）。 |
| `dht_bootstrap_nodes` | `string[]` | [] | 显式 bootstrap host:port 列表；public 表示主动使用公共节点。请参见 DHT 隐私说明。 |
| `sync_conf_url` | `string` | 未设置 | Hub 端点配置的 HTTP(S) URL；运行中刷新可更新端点，无需重启。 |
| `config_url` | `string` | 未设置 | sync_conf_url 的旧别名，勿同时使用。 |
| `config_refresh_interval` | `number` | 3600 | Hub 配置刷新初始后备间隔（秒）；服务端 refresh 或缓存会影响实际时序。0 禁用 Python 获取，但 Rust 仍获取，后备间隔至少 1 秒；双方都禁用远端配置时应省略 URL。 |
| `trackers` | `endpoint[]` | [] | 初始 Tracker 端点；顶层优先于 folder_config.trackers；共享还需启用 Tracker。 |
| `relays` | `endpoint[]` | [] | 初始 Relay 端点；顶层优先于 folder_config.relays；共享还需启用 Relay。 |
| `tracker_mode` | `string` | ha | ha 使用多个可用 Tracker；lb 选择 Tracker；仅使用 ha 或 lb。 |
| `tracker_refresh_interval` | `number` | 300 | Tracker 注册刷新间隔（秒）；双方兼容范围为 0.1–86400。 |
| `relay_fallback_delay` | `number` | 5 | 尝试 Relay 前的延迟（秒）；双方兼容范围 0–86400。 |
| `direct_upgrade_interval` | `number` | 10 | 尝试将 Relay 会话升级为直连的间隔（秒）；使用 0–86400。 |
| `network_check_interval` | `number` | 5 | 接口/网络变化检查间隔（秒）；0 禁用周期检查；使用 0–86400。 |
| `use_upnp` | `bool` | false | 主动启用路由器端口映射（UPnP，后备 NAT-PMP）；可能扩大网络可达范围，仅在自有网络使用。 |
| `external_port` | `u16` | 0 | 请求的外部 TCP 映射/通告端口；0 使用内部对等端口。 |
| `upnp_lease_duration` | `u32` | 3600 | 请求的正数租期（秒）。 |
| `upnp_timeout` | `number` | 2 | 路由器请求超时（秒）；双方兼容范围 0.1–60。 |
| `upnp_ssdp_address` | `string or pair` | 239.255.255.250:1900 | SSDP IPv4 目的地址，格式为 host:port 或 [IPv4, port]；通常无需修改。 |
| `natpmp_gateway` | `IPv4` | 自动 | 显式 NAT-PMP 网关；否则在支持环境检测默认 IPv4 网关。 |
| `natpmp_port` | `u16` | 5351 | NAT-PMP 网关 UDP 端口。 |

### 带宽与计划

| 字段 | JSON 类型 | 默认值 | 行为 |
| --- | --- | --- | --- |
| `download_limit` | `u64` | 0 | 初始下载上限（KiB/s），使用 0–2147483647。启动 JSON 中 0 表示不限速；已保存全局设置优先。 |
| `upload_limit` | `u64` | 0 | 初始上传上限（KiB/s）；语义同 download_limit。 |

### 新建共享及静态端点默认值

| 字段 | JSON 类型 | 默认值 | 行为 |
| --- | --- | --- | --- |
| `folder_defaults` | `object` | {} | 新建/加入共享的默认值；已有共享设置单独持久化。 |
| `folder_defaults.lan_discovery_mode` | `u8` | 3 | 旧嵌套 LAN 模式的后备值；顶层 lan_discovery_mode 优先。 |
| `folder_defaults.use_tracker` | `bool` | false | 若配置 Tracker，则默认对新共享启用。 |
| `folder_defaults.use_relay` | `bool` | false | 若配置 Relay，则默认对新共享启用；注意 shared_folders 中键名不同。 |
| `folder_defaults.use_dht` | `bool` | false | 新共享初始偏好；覆盖顶层 use_dht。 |
| `folder_config` | `object` | {} | 旧的静态端点配置，不是实时期望状态共享列表。 |
| `folder_config.trackers` | `endpoint[]` | [] | 后备初始 Tracker 端点。 |
| `folder_config.relays` | `endpoint[]` | [] | 后备初始 Relay 端点。 |
| `folder_config.dht_nodes` | `endpoint[]` | [] | 额外的初始 DHT bootstrap 端点。 |
| `folder_config.refresh` | `u64` | 未设置 | 接受的旧格式；使用 config_refresh_interval 或在线 Hub sync.conf 的 refresh 设置调度，不要依赖此静态字段控制实时周期。 |

### 已知密钥共享及设备关联初始化

| 字段 | JSON 类型 | 默认值 | 行为 |
| --- | --- | --- | --- |
| `shared_folders` | `object[]` | [] | 启动时一次性注册未知共享；之后省略该项不会删除已经注册的共享。 |
| `shared_folders[].dir` | `string` | 必填 | 实际本地目录，须遵守管理路径限制；首次加入建议使用可丢弃空目录。 |
| `shared_folders[].secret` | `string` | 必填 | 标准共享密钥而非公开占位符；视作凭据，勿将真实密钥提交版本控制。 |
| `shared_folders[].known_hosts` | `string or string[]` | [] | 初始已知对端（host:port，IPv6 使用方括号）。 |
| `shared_folders[].search_lan` | `bool` | true | 全局允许时对该共享使用 LAN 发现。 |
| `shared_folders[].use_dht` | `bool` | 共享默认 | 每个共享的 DHT 偏好。 |
| `shared_folders[].search_dht` | `bool` | 共享默认 | use_dht 的别名，勿同时设置。 |
| `shared_folders[].use_tracker` | `bool` | 共享默认 | 每个共享的 Tracker 偏好。 |
| `shared_folders[].use_relay_server` | `bool` | 共享默认 | 每个共享的 Relay 偏好；不是 use_relay。 |
| `shared_folders[].overwrite_changes` | `bool` | false (F: true) | 允许覆盖本地修改；除非明确希望只读副本覆盖，否则普通共享保持关闭；F 存储默认 true。 |
| `shared_folders[].use_sync_trash` | `bool` | true | 按保留策略将被替换/删除版本保存在归档。 |
| `shared_folders[].selective_sync` | `bool` | false | 初始选择性同步偏好（仅支持的共享类型）；明确设置以避免受已保存的选择性默认值影响。 |
| `shared_folders[].enable_placeholders` | `bool` | false | 在支持的场景启用 .rsls 占位符。 |
| `master_secret` | `string` | 未设置 | 关联设备初始化可选 M 密钥；作为凭据保护；已有注册不会重建。 |
| `identity` | `string` | 未设置 | 关联设备身份名称；未提供 M 密钥时可初始化新组。 |
| `master_hosts` | `string or string[]` | [] | 初始已知关联设备对端。 |
| `master_search_lan` | `bool` | true | 初始关联设备 LAN 偏好。 |
| `master_use_dht` | `bool` | 共享默认 | 初始关联设备 DHT 偏好。 |
| `master_use_tracker` | `bool` | 共享默认 | 初始关联设备 Tracker 偏好。 |
| `master_use_relay` | `bool` | 共享默认 | 初始关联设备 Relay 偏好。 |

### 管理 Web UI 与 API

| 字段 | JSON 类型 | 默认值 | 行为 |
| --- | --- | --- | --- |
| `webui` | `object` | {} | 管理监听配置；需重启。 |
| `webui.listen` | `string` | 127.0.0.1:8888 | HTTP(S) 监听 host:port；--http 优先。除非明确配置认证、TLS 和受控网络访问，否则保留回环地址。 |
| `webui.force_https` | `bool` | false | 使用提供的证书和私钥启用 TLS；本身不提供认证。 |
| `webui.ssl_certificate` | `string` | 未设置 | 证书 PEM 文件；强制 HTTPS 时必填。 |
| `webui.ssl_private_key` | `string` | 未设置 | 私钥 PEM 文件；强制 HTTPS 时必填；限制文件权限。 |
| `webui.api_key` | `string` | 未设置 | 非空管理 API 密钥；使用私有随机值，勿写入日志或 URL。 |
| `webui.login` | `string` | 未设置 | Basic 认证用户名；非空且不得包含冒号，须提供密码或兼容哈希。 |
| `webui.password` | `string` | 未设置 | Basic 认证密码；保护配置文件并使用 TLS 或可信隧道。 |
| `webui.password_hash` | `string` | 未设置 | 旧兼容的 64 位十六进制摘要，是 password_hash_unified 的别名；勿同时设置。不是现代 KDF，也不能替代 TLS。 |
| `webui.password_hash_unified` | `string` | 未设置 | 兼容密码摘要；迁移配置时配合兼容 salt 使用，不建议自行生成新哈希方案。 |
| `webui.password_hash_salt_unified` | `string` | 未设置 | 兼容密码摘要 salt（省略时为空）。 |
| `webui.context` | `string` | `"{}"`（字符串） | getwebuicontext 返回的不透明兼容上下文；不是 URL 前缀。 |


## 运行时限速与每周计划

启动 JSON 的限速为无符号整数，0 表示不限速。持久化管理 API 则使用 -1 表示不限速，0 表示暂停。每周计划在设置界面配置，不是顶层启动 JSON 字段。每条规则包含 day（周一=0 至周日=6）、start 与 end 小时（0–24，非空半开区间）、down_limit 与 up_limit（KiB/s）。同一天的区间不能重叠；未命中规则的时段使用全局限速。时间按守护进程所在主机的本地时钟，而不是浏览器时区。夏令时跳过的小时不执行规则，重复的小时两次均使用同一规则。如果无法读取本地时间，本次评估使用全局限速；手动暂停状态不变。这些时钟语义不代表已支持 Windows 原生守护进程或传输。
参见[传输设置](rustle-sync-usage.zh-CN.md)。

## 共享目录内的文件及安全

- `.sync/IgnoreList`：共享本地忽略规则，参见[使用指南](rustle-sync-usage.zh-CN.md)。
- `.sync/StreamsList`：允许同步的扩展属性规则，不要无差别加入系统安全元数据。
- `.sync/Archive`：按配置保留被替换或删除的旧版本；使用归档界面恢复，不要直接修改服务数据。
- `.sync/ID` 是身份验证凭据，不是配置。和原卷一起保留；挂载消失或被替换时会暂停同步。

## 实现说明

启动字段集合是共用的。下列仍然存在的差异已在字段表或代码中体现：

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

- [安装与部署](installation.zh-CN.md)
- [CLI 命令参考](cli-reference.zh-CN.md)
- [Hub 指南](rustle-sync-hub.zh-CN.md)
- [威胁模型](threat-model.zh-CN.md)
- [DHT 隐私取舍](adr/0007-dht-peer-discovery.zh-CN.md)
- [文档目录](../README.zh-CN.md#更多详细文档)

[返回文档目录](../README.zh-CN.md#更多详细文档)
