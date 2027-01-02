# 启动配置参考

[English](configuration-reference.md) | 简体中文

本文属于[文档目录](../README.zh-CN.md#更多详细文档)，说明本仓库 Rust 与 Python 守护进程都接受的**启动 JSON 配置**。文件位置、JSONC 语法、优先级、凭据、校验及带注释示例见[配置指南](configuration.zh-CN.md)。默认值针对全新状态目录中省略该字段的情况；已有设置可能优先。
`--dump-sample-config` 内的数值是建议覆盖值，并不一定是实际默认值。Windows 原生同步尚不是受支持的部署目标。

## 校验与应用配置

```sh
rustle-sync serve --dump-sample-config > config.jsonc
rustle-sync serve --config config.jsonc --print-config
```

JSONC 支持行注释和块注释。采用 JSON 布尔及数字类型（勿使用带引号的替代值）；可选字段不用时直接省略而非设为 null；只使用已知字段。`--print-config` 校验输入结构并打印规范 JSON，**不是**实际默认值、守护进程启动测试或合并持久化设置后的视图。输出可能含凭据：请使用可丢弃配置进行验证，不要直接粘贴到问题报告。实际启动还会检查取值范围、密钥、路径、认证及网络绑定。

明确指定的 `serve` 参数 `--storage`、`--listen`、`--http`（亦接受 `--webui.listen`）、`--interval`、`--max-parallel-peers` 及 `--link-url`（旧参数 `--link-domain`）优先于对应 JSON 配置。`--verbose` 增加诊断输出。通过 Web UI 或 `GET /api/v2/client/settings` 查看实际设置。已保存的设备名、上传/下载限速、归档保留、共享和文件默认目录、一次性传输有效期及每周计划在保存后会跨重启保留。特别是 Rust 会在全新状态卷初始化并保存启动设置；Python 在管理界面明确保存设置之前可能继续采用 JSON 默认值。两端均应通过管理界面可靠地修改，不要为应用配置而删除状态目录。其他大多数启动选项需要正常停止并重启。远端 Hub 的 sync.conf 可在运行时刷新；共享偏好和暂停状态可实时修改。

隔离测试配置（先建立目录，每个节点采用独立状态目录，切勿将管理界面直接暴露公网）：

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
| `webui.context` | `string` | 字符串) | getwebuicontext 返回的不透明兼容上下文；不是 URL 前缀。 |


## 运行时限速与每周计划

启动 JSON 的限速为无符号整数，0 表示不限速。持久化管理 API 则使用 -1 表示不限速，0 表示暂停。每周计划在设置界面配置，不是顶层启动 JSON 字段。每条规则包含 day（周一=0 至周日=6）、start 与 end 小时（0–24，非空半开区间）、down_limit 与 up_limit（KiB/s）。同一天的区间不能重叠；未命中规则的时段使用全局限速。时间按守护进程所在主机的本地时钟，而不是浏览器时区。夏令时跳过的小时不执行规则，重复的小时两次均使用同一规则。如果无法读取本地时间，本次评估使用全局限速；手动暂停状态不变。这些时钟语义不代表已支持 Windows 原生守护进程或传输。
参见[传输设置](rustle-sync-usage.zh-CN.md)。

## 共享目录内的文件及安全

- `.sync/IgnoreList`：共享本地忽略规则，参见[使用指南](rustle-sync-usage.zh-CN.md)。
- `.sync/StreamsList`：允许同步的扩展属性规则，不要无差别加入系统安全元数据。
- `.sync/Archive`：按配置保留被替换或删除的旧版本；使用归档界面恢复，不要直接修改服务数据。
- `.sync/ID` 是身份验证凭据，不是配置。和原卷一起保留；挂载消失或被替换时会暂停同步。

部署服务或开放网络监听前，请阅读[配置指南](configuration.zh-CN.md)、[安装与部署](installation.zh-CN.md)、[Hub 指南](rustle-sync-hub.zh-CN.md)、[DHT 隐私取舍](adr/0007-dht-peer-discovery.zh-CN.md)、[威胁模型](threat-model.zh-CN.md)及[文档目录](../README.zh-CN.md#更多详细文档)。
