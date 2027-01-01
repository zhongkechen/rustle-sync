# 使用 Docker Compose 运行

[English](docker-compose.md) | 简体中文

若希望用可自动重启的 Linux 容器，而不是一长串 `docker run` 参数，可使用本仓库中的 Compose 文件。示例固定使用已发布的 `v0.6.1` 镜像，并推荐 `ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1`。不要使用 `v0.6.0`：该标签的 Linux `arm64` Rust 镜像发布有误。同步重要数据前请先备份；不同实现请使用独立状态卷。

请把 [`compose.yaml`](../compose.yaml) 以及需要时的 [`compose.hub.yaml`](../compose.hub.yaml) 复制到专用部署目录。不要只在源码 checkout 里保存持久状态。

已发布镜像以 UID/GID `10001` 运行，状态目录为 `/data`，守护进程命令为：

```text
serve --config /config/rustle-sync.json --storage /data --listen 0.0.0.0:36481 --http 0.0.0.0:8888
```

进程在容器**内部**监听全部接口，以便 Docker 发布端口。宿主机发布仍把管理端口限制在回环地址。管理端口绑定非回环地址时必须提供凭据，因此配置文件中若没有登录名或 API 密钥，容器不会启动。镜像未定义 `HEALTHCHECK`，也不包含 `curl` 一类 HTTP 客户端；请用 `docker compose ps`、日志和管理界面确认节点已启动。

## 快速开始

安装 Docker Engine 及 Compose 插件。在包含 `compose.yaml` 的空部署目录中执行：

```sh
install -d -m 700 rustle-config
install -d shares
password=$(openssl rand -hex 24)
printf '{"directory_root":"/shares","webui":{"login":"admin","password":"%s"}}\n' "$password" \
  > rustle-config/rustle-sync.json
chmod 0644 rustle-config/rustle-sync.json
sudo chown 10001:10001 shares
docker compose up -d
```

打开 <http://127.0.0.1:8888/gui/>，使用用户名 `admin` 和生成的密码登录。密码保存在 `rustle-config/rustle-sync.json` 中，请妥善保管。UID `10001` 必须能读取该绑定挂载的配置文件，因此示例对文件使用 `0644`，同时把文件放在权限为 `0700` 的目录中。

若改用 Python 镜像，可在环境或 `compose.yaml` 旁的 `.env` 中设置 `RUSTLE_SYNC_IMAGE=ghcr.io/zhongkechen/rustle-sync-python:v0.6.1`。不要让两个正在运行的守护进程共用同一状态卷。

## 目录布局与权限

| 宿主机路径 | 容器路径 | 用途 |
| --- | --- | --- |
| 命名卷 `rustle-sync-data` | `/data` | 节点身份、共享密钥、索引及其他守护进程状态 |
| `./rustle-config/rustle-sync.json` | `/config/rustle-sync.json`（只读） | 启动 JSON，含管理凭据 |
| `./shares` | `/shares` | 准备同步的目录 |

`directory_root` 设为 `/shares`，使 Web UI 的路径浏览限制在已挂载的共享树内。若还需其他宿主机目录，请增加绑定挂载，并确保每个共享路径都位于 UID `10001` 可读写的目录中。

镜像会创建属于 `10001:10001` 的 `/data`。新建命名卷会继承该所有权。若改用宿主机绑定挂载保存状态，请先创建目录并执行 `sudo chown -R 10001:10001 /path/to/state`。共享目录同样需要该所有权，或其他允许 UID `10001` 写入的权限。首次启动出现权限错误，通常是因为宿主机目录仍属于当前登录账户。

请在 `docker compose up` 之前把 `rustle-config/rustle-sync.json` 创建为普通文件。若宿主机路径不存在，Docker 会在挂载点创建目录，守护进程将无法读取配置。

## 首次登录与远程管理

Compose 文件发布 `127.0.0.1:8888:8888`。在 Docker 宿主机上打开 <http://127.0.0.1:8888/gui/>。`8888` 是管理界面和 API，`36481` 是对端同步监听端口。不要把 `8888` 填成已知主机或共享端口。

若要在不把管理界面发布到局域网或公网的情况下管理远程节点，可在工作站上通过 SSH 转发回环端口：

```sh
ssh -N -L 8888:127.0.0.1:8888 user@node.example.com
```

然后在工作站打开 <http://127.0.0.1:8888/gui/>。远程 Compose 发布应保持为 `127.0.0.1`。原生安装的相同隧道见[守护进程指南](rustle-sync-daemon.zh-CN.md#选择对端连接方式)。

## 添加共享

1. 在宿主机 `shares/` 下创建目录，或把已有目录 `chown` 为 `10001:10001`。
2. 在 Web UI 中选择「添加共享 → 新建共享」，填写**容器内**路径，例如 `/shares/photos`，不要填宿主机路径。
3. 对只需接收文件的一方提供只读密钥。
4. 在另一节点用该密钥和本地目录加入。若双方在同一局域网，仅当局域网发现确实能到达对端时才保持开启；否则在 **已知主机** 中加入对端的**同步**地址（`host:36481`）。

详见[创建或加入共享](rustle-sync-usage.zh-CN.md#创建或加入共享)。新建共享在你启用之前不会使用 Tracker 和 Relay。Hub 是可选的。

## 端口、局域网发现与主机网络

默认 Compose 文件发布：

| 宿主机发布 | 容器监听 | 用途 |
| --- | --- | --- |
| `127.0.0.1:8888` | TCP `8888` | 管理界面和 API |
| `36481/tcp` | TCP `36481` | 对端同步 |
| `36481/udp` | UDP `36481` | 对端 uTP |

守护进程还会绑定 UDP `3838` 用于局域网发现（组播 `239.192.0.0` 与本地广播）。Docker 桥接网络通常无法可靠转发这些局域网报文，即使发布了 `3838/udp` 也一样。其他主机上的对端应使用可达的同步地址、[自托管 Hub](#自托管-hub)，或主机网络。

主机网络（`network_mode: host`）让容器共享宿主机的局域网套接字，可能恢复局域网发现。它同时会停用 Compose 端口发布：除非把命令改成 `--http 127.0.0.1:8888`，否则管理监听会变成镜像默认的宿主机 `0.0.0.0:8888`。主机网络仅适用于 Linux，并且是一种取舍。除非已确认必须使用局域网发现且管理端口仍留在回环地址，否则优先使用桥接网络，再配合已知主机或 Hub。

除非你主动启用，否则 `use_upnp` 保持关闭。只开放预期对端需要的端口。

## 日志与详细诊断

```sh
docker compose logs -f daemon
```

如需连接、对账和传入文件请求摘要，可替换服务命令，在保留镜像默认参数的同时加上 `--verbose`：

```yaml
command:
  - serve
  - --config
  - /config/rustle-sync.json
  - --storage
  - /data
  - --listen
  - 0.0.0.0:36481
  - --http
  - 0.0.0.0:8888
  - --verbose
```

然后执行 `docker compose up -d`。对外分享日志前请先检查内容，不要包含共享密钥、密码或令牌。

## 升级

1. 用 `docker compose stop` 停止服务。
2. 备份配置文件、状态卷和共享目录。
3. 把 `compose.yaml` 中的镜像标签改为新的已发布版本。不要使用 `v0.6.0`。
4. 执行 `docker compose pull` 和 `docker compose up -d`。
5. 确认节点身份、共享、对端以及一份测试文件后，再用于重要数据。

回滚时先停止新容器，再恢复对应的升级前备份。不要假定可以直接降级。测试 Rust 与 Python 时请使用独立状态卷。

## 备份状态卷

同步不是备份。先停止守护进程，再复制完整的 `/data` 卷，包括 SQLite 旁路文件。例如：

```sh
docker compose stop
docker run --rm \
  -v rustle-sync_rustle-sync-data:/data:ro \
  -v "$PWD/backup:/backup" \
  debian:bookworm-slim \
  tar -C /data -czf /backup/rustle-sync-data.tgz .
docker compose start
```

卷名由 `COMPOSE_PROJECT_NAME` 加上 `_rustle-sync-data` 组成。默认项目名是 `rustle-sync`。可用 `docker volume ls` 确认。同时备份 `rustle-config/rustle-sync.json` 和共享目录，包括各共享的 `.sync` 元数据。

状态文件和状态备份可能包含可读取的共享密钥及设备私钥。当前版本不会加密本地静态状态。请像保护凭据一样保护这些副本。参见[威胁模型](threat-model.zh-CN.md)。

不要单独复制正在运行的 SQLite 数据库文件，也不要把删除状态卷当作“重置”手段，除非你确实要销毁该节点身份。

## 自托管 Hub

[`compose.hub.yaml`](../compose.hub.yaml) 使用同一 Rust 镜像运行 Hub。Hub 不保存共享文件。守护进程上的共享在你于共享设置或 `folder_defaults` 中启用之前，Tracker 和 Relay **保持关闭**。

除非传入 `--no-tracker` 或 `--no-relay`，`rustle-sync hub` 会在 TCP/UDP `3000` 启动 Tracker，并在 TCP `3001` 启动 Relay。Compose 示例默认关闭这两个监听，并且只把 HTTP `8080` 发布到宿主机回环地址：

```sh
docker compose -f compose.hub.yaml up -d
curl -fsS http://127.0.0.1:8080/sync.conf
curl -fsS http://127.0.0.1:8080/link -o /dev/null
```

关闭 Tracker 和 Relay 后，`/sync.conf` 会返回空的 `trackers` 与 `relays` 列表，这足以提供私有落地页。若要对端互相发现或中继：

1. 把 `RUSTLE_HUB_PUBLIC_HOST` 设为每个对端都能解析的主机名或地址。未设置 `--public-host` 时，通配监听会被公告为 `127.0.0.1`。
2. 用 `compose.hub.yaml` 中注释掉的 Tracker/Relay 块替换 Hub 的 `command` 和 `ports`。
3. 发布 `3000/tcp`、`3000/udp` 和 `3001/tcp`。Tracker 的 TCP 与 UDP 使用同一端口号。
4. 在每个守护进程上设置 `sync_conf_url`，并为需要使用它们的共享启用 Tracker 和 Relay。

可选 DHT 引导需要 `--dht 0.0.0.0:6881` 以及发布 UDP `6881`。除非明确需要，否则保持关闭。

通过反向代理发布 HTTP 不会自动开放 Tracker 或 Relay。请让 Hub HTTP 保持在回环地址，由代理终止 TLS。Hub 本身不终止 TLS。

落地页和 `/sync.conf` 的 Caddy 示例：

```caddy
hub.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

nginx 示例：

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

若其他主机上的守护进程必须在没有代理的情况下访问 `http://hub.example.com:8080/sync.conf`，请把发布改为 `8080:8080`，而不是回环映射，并把该端口限制给你的对端。守护进程 JSON、公告地址和落地页路径见 [Hub 指南](rustle-sync-hub.zh-CN.md)。

## 排查

**`/data`、`/shares` 或配置文件权限不足。** 用 `docker compose exec daemon id` 确认进程 UID 为 `10001`。把宿主机共享目录 `chown` 为 `10001:10001`。配置文件必须能被该 UID 读取。缺失的配置文件会变成目录挂载，并在启动时失败。

**管理界面无法打开。** 在 Docker 宿主机使用 <http://127.0.0.1:8888/gui/>，或使用上文的 SSH 隧道。`docker compose ps` 应显示 `8888` 发布在 `127.0.0.1`。未提供凭据的请求会返回 HTTP 401。

**对端一直离线。** 确认对方能访问 TCP 和 UDP `36481`，而不是 `8888`。若局域网发现无法穿过容器网桥，请添加已知主机。跨越 NAT 时，使用可达地址，或在 Hub 与共享上同时启用 Tracker/Relay。确认 `/sync.conf` 公告的是公共主机和端口，而不是 `127.0.0.1`。

**共享报告挂载缺失或已被替换。** 在相同容器路径恢复原来的绑定挂载。不要删除 `.sync/ID`，也不要把重建目录当作排查捷径。参见[挂载丢失保护](rustle-sync-daemon.zh-CN.md)。

**Hub 的 `/sync.conf` 没有 Tracker 或 Relay。** 默认 Hub Compose 命令传入了 `--no-tracker` 和 `--no-relay`。在期望发现功能之前，请启用这些监听并设置 `--public-host`。

**Compose 把配置文件启动成了目录。** 停止服务；若误创建的 `rustle-config/rustle-sync.json` 目录中没有需要保留的数据，将其删除，创建 JSON 文件后重新启动。

[返回文档目录](../README.zh-CN.md#更多详细文档)
