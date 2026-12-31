# ADR 0007 — 按文件夹启用 DHT 对端发现

[English](0007-dht-peer-discovery.md) | 简体中文

**已实现 · 2026-12-21** · 适用于 Rust 和 Python

## 决策

**由用户按文件夹启用基于分布式哈希表（DHT）的对端发现。** 两台设备可能位于不同网络，地址会变化，也没有共用的 Tracker。只要有可达的引导节点，双方就能通过 [BEP 5](https://www.bittorrent.org/beps/bep_0005.html) 查找对方。Rustle Sync 的[自托管 Hub](../rustle-sync-hub.zh-CN.md) 可以提供这个引导节点。

手工维护的对端地址可能过期。使用 DHT 时，节点可以定期更新自己的地址。只要能联系上已知的其他 DHT 节点，即使最初的引导节点离线，也能继续查找对端。由于这会产生周期性的 UDP 流量并暴露共享的标识信息，默认对每个文件夹关闭这项功能。

DHT 返回候选地址。后续同步会话仍负责认证对端、检查共享权限和传输文件。双方无法直连时，仅靠发现地址无法送达文件。此时可以另行配置中继。

## 如何启用

| 范围 | 行为 |
| --- | --- |
| 守护进程 | `enable_dht` 默认为 `true`，即使没有文件夹使用 DHT，也可能已有 UDP 监听。设为 `false` 可关闭节点的 DHT 服务。 |
| 文件夹 | `searchdht` 默认为 `false`。双方在创建或加入共享时启用，或通过 `PATCH /api/v2/folders/{id}/prefs` 提交 `{"searchdht":true}`。守护进程安排查找时会跳过已暂停的文件夹。 |
| 启动配置 | `folder_defaults.use_dht` 设置新文件夹的默认值。`shared_folders[].use_dht` 可为单个预配置文件夹覆盖默认值。 |
| 引导节点 | 新节点默认没有公共引导地址。可在 `dht_bootstrap_nodes` 中提供 `host:port` 字符串列表，配置 `folder_config.dht_nodes`，或通过 `sync_conf_url` 从 Hub 的 `/sync.conf` 获取 `dht_nodes`。 |

在同一台机器上测试时，可以启动一个只提供 DHT 和配置接口的 Hub。

```sh
rustle-sync hub --no-tracker --no-relay --no-link \
  --dht 127.0.0.1:6881 --conf 127.0.0.1:8080 --public-host 127.0.0.1
```

将两个守护进程的 `sync_conf_url` 都设为 `http://127.0.0.1:8080/sync.conf`，并在双方的同一共享上启用 `searchdht`。跨主机使用时，监听地址和公告地址都要让对端可达。节点重启后可以复用缓存的节点地址。新节点仍需可达的引导节点。

## 查找、公告与隐私

1. 节点通过 UDP 发送 `get_peers`，取共享标识的前 20 字节作为 `info_hash`。A/B、D/E/F 和 M 的标识本身就是 20 字节。G/H 的标识为 32 字节，仅在 DHT 查找中使用前缀。持久化的 [DHT 节点 ID](0001-local-storage-format.zh-CN.md) 与共享标识、同步对端 ID 相互独立。
2. 应答可以包含对端地址和距离查找键更近的 DHT 节点。客户端继续向这些节点查询，并使用应答节点发放的令牌发送 `announce_peer`。令牌只允许登记地址，不能授予文件夹访问权限。

DHT 参与者可以将查找键与网络地址关联起来。查询和公告中不包含文件夹密钥、文件名或内容。单靠自建引导节点无法限制谁能加入网络。如需私有发现，应将网络访问限制在可信对端或 VPN 内。关闭文件夹的 DHT 选项也无法撤回其他节点已缓存的公告。

## 刷新间隔与 UDP 端口选择

[Rust](../../rust/src/daemon.rs) 和 [Python](../../python/rustle_sync/daemon.py) 的 DHT 默认刷新间隔均为 **180 秒**。可将 `dht_refresh_interval` 设为 0.1 至 86400 秒之间的数值，含两个端点。节点有活动共享和可用的引导路径后即可发起首次查找。

| 启用 uTP 时的配置 | DHT 使用的套接字 | 仅用 uTP 同步时公告的端口 |
| --- | --- | --- |
| 省略 `dht_port` | 复用 uTP 实际绑定的套接字。即使端口冲突导致 uTP 改用其他 UDP 端口，仍保持复用。 | 设置 `implied_port=1`，由接收方采用观察到的 UDP 源端口。 |
| 将 `dht_port` 设为 uTP 实际绑定的端口 | 复用同一套接字，无需重复绑定。 | 同上。 |
| 将 `dht_port` 设为其他端口或 `0` | 单独绑定 UDP 套接字。设为零时由系统分配临时端口。 | 显式公告 uTP 端口。此时 DHT 源端口无法接收 uTP 流量。 |

启用 TCP 时，无论是否复用套接字，节点都公告 TCP 端口。可通过 `GET /api/v2/client/settings` 对比 `dht_port` 和 `udp_port`，核对实际绑定的端口。

## 避免 NAT 后的节点连接自己

守护进程会从匿名 DHT 候选中排除本机监听地址和当前的 UPnP 或 NAT-PMP 映射地址。Rustle Sync Hub 在 `get_peers` 应答的顶层 `ip` 字段中返回查询方的 UDP 源地址。守护进程仅在事务和应答节点都与已发查询匹配时读取这个可选字段。Tracker 应答可通过 `ea` 报告它观察到的地址。守护进程会检查该 IP 上观察到的源端口、公告端口和配置的外部端口。同一 IP 上的其他端口仍可用于发现对端。

未知的转发地址仍可能把连接送回本机。若隧道认证后的握手消息携带本机对端 ID，接收端会返回带有本机对端 ID 的 `error` 并拒绝连接。发起端会记住这次连接的实际目标地址。守护进程在内存中最多保留 256 个地址。经握手确认的本机地址保留一小时，DHT 或 Tracker 报告的地址保留十分钟。列出或连接已缓存的 DHT 对端前，守护进程会重新检查这些地址。若地址信息和握手都无法确认某个地址属于本机，该地址仍会保留为候选。

## 验证

[发现用例](../../e2e/test_discovery.py)覆盖 A/B 共享通过 Hub 引导、复用 UDP 套接字、端口冲突后回退以及显式指定端口时的传输。使用独立套接字的用例会在第二个对端加入前查询 Hub，避免反向连接掩盖端口公告错误。[G/G 用例](../../e2e/test_transports.py)双向核对文件内容。[Python 测试](../../python/tests/test_dht.py)还覆盖 G/H、D/E、多跳查找和 IPv6。

为[端到端测试](../development.zh-CN.md#端到端测试)指定 `--profile rustle --feature discovery --case '*dht*'`，在 Python 和 Rust 的四种配对上运行发现用例。传输用例关闭 LAN 发现、Tracker 和中继，清空已知地址列表。其中一个用例把 TCP 端口转发回本机，验证守护进程只拨号一次，同时能从同一 IP 上的另一个对端接收文件。另一个用例在发现候选后启用本地 Tracker，验证迟到的 `ea` 能移除已缓存的本机地址。`v3` 的[管理接口用例](../../e2e/test_management.py)只检查本机文件夹与关联设备的偏好设置。
