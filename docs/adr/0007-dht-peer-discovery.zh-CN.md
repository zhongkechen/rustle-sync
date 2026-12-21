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
3. 启用 TCP 时，节点公告 TCP 端口。只用 uTP 同步时，省略 `dht_port` 即可复用 uTP 套接字。此时 `implied_port=1` 让接收方采用实际观察到的 UDP 源端口，本机因端口冲突改用其他端口后也适用。可通过 `GET /api/v2/client/settings` 核对 `dht_port` 和 `udp_port`。

DHT 参与者可以将查找键与网络地址关联起来。查询和公告中不包含文件夹密钥、文件名或内容。单靠自建引导节点无法限制谁能加入网络。如需私有发现，应将网络访问限制在可信对端或 VPN 内。关闭文件夹的 DHT 选项也无法撤回其他节点已缓存的公告。

## 实现差异

[Rust 守护进程](../../rust/src/daemon.rs)默认每 180 秒刷新，[Python 守护进程](../../python/rustle_sync/daemon.py)默认为 300 秒。要统一周期，可显式设置 `dht_refresh_interval`。两端共用配置时应写明引导地址，仅 [Python](../../python/rustle_sync/dht.py) 会展开 `public` 预设。

**只用 uTP 同步时，建议复用 UDP 套接字。** 在 Linux 回环实验中，uTP 使用端口 29601，DHT 使用 29602。引导节点为 [Rust](../../rust/src/daemon/discovery.rs) 登记了 29601，为 [Python](../../python/rustle_sync/dht.py) 登记了 29602。Python 在使用独立套接字时仍设置 `implied_port=1`，可能使对端误连 DHT 监听端口。省略 `dht_port` 可避开这一差异。

## 验证与互操作范围

在 Linux 上验证 [`3f53293`](https://github.com/zhongkechen/rustle-sync/tree/3f53293e368514d01ec78031bddf2c46aeb810ff) 时，Python 与 Rust 的四种配对各通过了三个[发现用例](../../e2e/test_discovery.py)和一个[双向传输用例](../../e2e/test_transports.py)，共 16 次。三个 A/B 用例覆盖 Hub 配置、复用 UDP 套接字和端口冲突后的回退。G/G 用例双向核对文件内容。[Python 测试](../../python/tests/test_dht.py)还覆盖 G/H、D/E、多跳查找和 IPv6。

DHT 对端发现属于 Rustle Sync 扩展档位。验证时使用全新的节点状态，关闭 LAN 发现、Tracker 和中继，清空已知地址列表。为[端到端测试](../development.zh-CN.md#端到端测试)指定 `--profile rustle --feature discovery --case '*dht*'`。`v3` 的[管理接口用例](../../e2e/test_management.py)只检查本机文件夹与关联设备的偏好设置。

[Resilio Sync 同版本互测](https://github.com/zhongkechen/rustle-sync/pull/293)中，Linux 2.8.1 和 3.1.3 均接受 `use_dht=true`，但拒绝 `folder_config.dht_nodes`。A/B 共享在添加已知地址后才传输成功。与这些版本的 DHT 互操作仍未确认。实验未接入公网 DHT。
