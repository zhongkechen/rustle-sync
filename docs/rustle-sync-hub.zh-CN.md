# 自托管 Hub

[English](rustle-sync-hub.md) | 简体中文

把 `rustle-sync hub` 跑在同步节点都能访问的主机上。Hub 帮对端互相发现，并在不能直连时中继流量。持有共享文件的设备仍各自运行[守护进程](installation.zh-CN.md)。Hub 不创建共享，也不存放文件副本；同一局域网或已知地址直连都可以不经 Hub。

Tracker 和 Relay 会限制连接数、待确认路由数、发现记录及发送队列的大小。每个 Relay 对端最多保留 128 条路由，每个客户端 IP 最多保留 512 条路由。未确认的 `CONNECT` 路由会在 15 秒后过期。Relay 不允许替换仍在线的注册：对仍存活对端 ID 的新 `REGISTER` 会被拒绝，只有先前连接已经消失后才接受替换。替换时总会拆除遗留路由并向另一方发送 `CLOSE`。旧协议仍无法认证对未占用对端 ID 的注册请求。请将这些服务限制在可信网络或 VPN 内，不要把资源限制当作访问控制。Tracker 的 `la` 必须是长度为 4、6、16 或 18 字节的紧凑地址，`la_list` 最多包含 16 个这样的地址。同一 IP 地址的原始 UDP 通告可以刷新现有 Tracker 注册；在注册过期前，要换到另一个 IP 地址须通过流式连接重新注册。

## 在本机试跑

先按 [安装与部署](installation.zh-CN.md) 安装 Rustle Sync。打开一个终端启动 Hub：

~~~sh
rustle-sync hub --tracker 127.0.0.1:3000 --relay 127.0.0.1:3001 --conf 127.0.0.1:8080

# 在第二个终端运行
curl -fsS http://127.0.0.1:8080/sync.conf
~~~

配置响应应列出 `trackers`、`relays` 的回环地址，以及以秒为单位的 `refresh`。回环地址只在同一台主机上可用。再运行 `curl -fsS http://127.0.0.1:8080/link -o /dev/null` 可单独检查默认分享链接落地页。

## 让其他主机访问 Hub

把 `hub.example.com` 换成所有参与节点都能解析、访问的主机名。示例监听所有 IPv4 网卡；在内网中优先绑定内网网卡，或将入站访问限制在同步节点。若通过公网 HTTPS 反向代理发布配置，建议让 `--conf` 继续监听回环，并让客户端使用代理上的 HTTPS 配置地址。

~~~sh
rustle-sync hub \
  --tracker 0.0.0.0:3000 \
  --relay 0.0.0.0:3001 \
  --conf 0.0.0.0:8080 \
  --public-host hub.example.com
~~~

若要让 Hub HTTP 保持回环监听，同时在全部接口上提供 Tracker、Relay 和可选 DHT 引导，可以使用：

```sh
rustle-sync hub --tracker 0.0.0.0:3000 --relay 0.0.0.0:3001 --conf 127.0.0.1:8080 --dht 0.0.0.0:6881
```

| 服务 | 默认或示例端口 | 对端何时需要访问 |
| --- | --- | --- |
| Tracker | TCP 3000 | 需要发现同一共享中的其他对端时。 |
| 中继 | TCP 3001 | 对端无法直连，需要中继流量时。部署时要估算中继带宽。 |
| 配置和链接落地页 | HTTP TCP 8080，默认回环监听 | 通过 `/sync.conf` 获取服务地址，或打开公开的链接落地页时。 |
| 可选 DHT 引导 | 本例使用 UDP 6881 | 需要时加上 `--dht 0.0.0.0:6881` 并放行该 UDP 端口；节点也须为共享启用 DHT。 |

裸 UDP Tracker 仍支持登记和查询。数据报响应和 DHT 路由按 IP 限流，
因此同一 NAT 后的客户端共享限制。

`--public-host` 改的是 `/sync.conf` 公告的主机名，不是监听地址或端口。IPv4 监听为通配地址且未设置该参数时，会公告 `127.0.0.1`。使用 NAT 或容器端口转发时，要保证公告端口对客户端可达；HTTP 反向代理不会自动开放 Tracker 和中继端口。需要公告 IPv6 地址时可用 `--public-host6`。`--refresh` 控制客户端刷新服务地址的间隔（默认 3600 秒）；`--peer-ttl` 控制 Tracker 注册的有效时间（默认 600 秒）。

## Docker Compose

把下面的内容保存为专用 Hub 目录中的 `compose.yaml`。它使用与[守护进程 Compose 示例](installation.zh-CN.md#docker-compose)相同的 Rust `v0.6.1` 镜像。守护进程上的共享在你启用之前不会使用 Tracker 和 Relay。除非传入 `--no-tracker` 或 `--no-relay`，`rustle-sync hub` 会在 TCP/UDP `3000` 启动 Tracker，并在 TCP `3001` 启动 Relay。本示例默认关闭这两个监听，并且只把 HTTP `8080` 发布到宿主机回环地址。

```yaml
name: rustle-sync-hub

services:
  hub:
    image: ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
    container_name: rustle-sync-hub
    restart: unless-stopped
    user: "10001:10001"
    command:
      - hub
      - --no-tracker
      - --no-relay
      - --conf
      - 0.0.0.0:8080
    ports:
      - "127.0.0.1:8080:8080"
```

```sh
docker compose up -d
curl -fsS http://127.0.0.1:8080/sync.conf
curl -fsS http://127.0.0.1:8080/link -o /dev/null
```

关闭 Tracker 和 Relay 后，`/sync.conf` 会返回空的 `trackers` 与 `relays` 列表。若要对端互相发现或中继，改用下面的服务定义：

```yaml
name: rustle-sync-hub

services:
  hub:
    image: ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
    container_name: rustle-sync-hub
    restart: unless-stopped
    user: "10001:10001"
    command:
      - hub
      - --tracker
      - 0.0.0.0:3000
      - --relay
      - 0.0.0.0:3001
      - --conf
      - 0.0.0.0:8080
      - --public-host
      - hub.example.com
    ports:
      - "3000:3000/tcp"
      - "3000:3000/udp"
      - "3001:3001/tcp"
      - "127.0.0.1:8080:8080"
```

把 `hub.example.com` 换成每个对端都能解析的名称。然后在需要使用它们的共享上启用 Tracker 和 Relay。可选 DHT 引导需要 `--dht 0.0.0.0:6881` 以及发布 UDP `6881`。请让 Hub HTTP 保持在回环地址，由反向代理终止 TLS；Hub 本身不终止 TLS。通过代理发布 HTTP 不会自动开放 Tracker 或 Relay。

```caddy
hub.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

```nginx
server {
  listen 443 ssl;
  server_name hub.example.com;
  # 在此配置 ssl_certificate 与 ssl_certificate_key。
  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
  }
}
```

若其他主机必须在没有代理的情况下访问 `/sync.conf`，请把发布改为 `8080:8080`，而不是回环映射，并把该端口限制给你的对端。升级时先停止服务，修改镜像标签，再拉取并重新启动。用 `docker compose logs -f hub` 查看日志。

## 让守护进程使用 Hub

先从**另一台主机**访问 `/sync.conf`，核对返回的服务地址是否可达。把下面的字段合并到每个节点已有的 JSON 中，再用 `rustle-sync serve --config /path/to/config.json` 重启。示例用的是受信网络内的 HTTP 监听：

~~~json
{
  "sync_conf_url": "http://hub.example.com:8080/sync.conf",
  "folder_defaults": {
    "use_tracker": true,
    "use_relay": true
  }
}
~~~

这些默认值供未显式指定选项的新共享使用。通过 Web UI 创建或加入时，请在表单勾选 Tracker 和 Relay；对已有共享，请在同步偏好中显式启用。若在 `shared_folders` 中声明启动共享，逐共享字段叫 `use_tracker` 和 `use_relay_server`，与 `folder_defaults.use_relay` 的拼写不同。只配置 URL，不会为共享自动启用 Tracker 或中继。

共享启用 Tracker 后，默认 `"tracker_mode": "ha"` 会查询所有配置的 Tracker（最多 16 项），合并发现的对端地址。显式设置 `"tracker_mode": "lb"` 则按原有共享哈希选择单个端点，仅适合名单互通或有意按共享分片的 Tracker。中继端点选择不变。

DHT 独立于 Tracker，仍须按共享启用。不含 `dht_nodes` 的 `sync.conf` 不会提供 DHT 引导地址。可以设置自建引导节点 `"dht_bootstrap_nodes": ["bootstrap.example.com:6881"]`，或者显式设置 `"dht_bootstrap_nodes": ["public"]` 使用公共 Mainline 引导节点。默认不访问公共引导服务；使用公共 DHT 可能向 DHT 参与者暴露共享发现标识和端点。

验证 Tracker 时，用两个节点加入同一个测试共享，暂时去掉已知对端并关闭该共享的局域网发现和 DHT，确认对端可以连接并收到小文件。验证中继时，另选两端不能直连、但都能访问 Hub 的受控网络，检查对端连接类型和文件内容。直连成功不说明中继可用。两项验证都用临时共享，不动真实数据。

如果读不到 Hub 配置，先查 HTTP 监听、防火墙和反向代理；配置能读但发现不了对端，查公告地址、TCP 3000 和共享的 Tracker 设置；已发现但传不动，再查直连是否可达，或查 TCP 3001 和中继设置。完整参数见 `rustle-sync hub --help`。

## 自托管分享链接落地页

Hub 在 `/sync.conf` 使用的 HTTP 端口上默认提供 `/link` 和首页 `/`。可用 `--link-path` 增加一个自定义路径，原有路径仍可用。只需要链接服务时，可关闭 Tracker 和中继：

~~~sh
rustle-sync hub --no-tracker --no-relay --conf 127.0.0.1:8080 --link-path /shares/open
rustle-sync serve --link-url https://links.example.com/shares/open
~~~

把域名指向 HTTPS 反向代理，将落地页路径原样转发给 Hub。Hub 本身不终止 TLS，本机测试可显式填写 HTTP URL。页面所需资源都内嵌，不需要为 JS 或 CSS 单独配置转发。不要把守护进程的管理端口当公共链接站点暴露。只想保留 `/sync.conf` 可用 `hub --no-link`；`--no-conf` 会关闭整个 HTTP 监听。

JSON 启动配置可写 `"link_url": "https://links.example.com/shares/open"`，命令行 `serve --link-url` 优先。地址里的协议、端口和明确指定的路径都会保留，包括明确写出的 `/` 或结尾斜杠。原有 `--link-domain` 和 `link_domain` 仍可用；省略路径时默认为 `/link`，只写域名时默认为 HTTPS。URL 不能带登录信息、查询字符串或片段。设定只影响新生成的链接；未配置时，一次性文件发送仍生成原有 URI。

- **文件夹：** 在发送端 Web UI 的共享详情生成只读或读写链接，接收端到「添加共享 → 加入」中粘贴。管理 API 可用 `POST /api/v2/folders/{id}/link`（默认只读，可传 `hosts` 和 `readonly`）生成，再用 `POST /api/v2/folders` 提交本机 `path`，并把文件夹链接放在 `link` 或 `secret` 中。链接里携带的主机地址会保留，并与额外提供的 `known_hosts` 合并；空的 `known_hosts` 列表不会丢弃这些地址。普通文件夹链接携带对应共享密钥，不另设邀请到期、审批或逐成员撤销。
- **一次性文件发送：** 使用原有文件发送和接收界面；链接保留任务有效期、文件信息和已指定的直连地址。
- **已有的原版邀请：** 落地页可在用户点击后通过 `btsync:` 交给已安装的客户端。这不代表实现了高级共享邀请、审批或其他原版服务。

链接数据放在 `#` 后，不随 HTTP 请求发送。落地页不存邀请、不接收文件上传，也不加载第三方资源。把完整网址当作密钥保管。接收端可直接粘贴链接，无须访问落地页；文件仍由对端直传或经现有中继传输。不在同一局域网时，请配置发现服务或随链接提供可访问的对端地址。

Hub 运维人员能观察到什么、以及部署限制，见[威胁模型](threat-model.zh-CN.md)。

[返回文档目录](../README.zh-CN.md#更多详细文档)
