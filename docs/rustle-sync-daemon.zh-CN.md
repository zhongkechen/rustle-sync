# 部署守护进程

[English](rustle-sync-daemon.md) | 简体中文

请先通过[安装渠道](installation.zh-CN.md)在 Linux 或 Apple Silicon macOS 上安装 Rustle Sync，或从仓库源码构建（Python 可运行 `python3 -m pip install ./python`；原生构建见 [Rust 守护进程指南](../rust/README.md)）。为每个节点指定单独的状态目录。

```sh
rustle-sync serve --storage "$PWD/.rustle-sync" --listen 127.0.0.1:36481 --http 127.0.0.1:8888
```

`--listen` 是对端同步地址。示例只允许本机连接；跨主机同步时改为你控制的网卡地址。`--http` 是管理接口和 Web UI 地址，默认是 `127.0.0.1:8888`。打开 `http://127.0.0.1:8888/gui/` 可以管理共享、查看对端和恢复历史版本。管理接口建议保持回环监听，不直接暴露到公网。重启时复用 `--storage`，并确保状态目录仅服务账户可读写。

对于可写共享，守护进程会记录配置路径实际对应的目录。若磁盘卸载，或同一路径下出现了另一个目录，守护进程会停止扫描该共享，不会传播删除。恢复原挂载后可继续同步。如果是有意将数据迁移到新目录或文件系统，请先确认文件完整，再断开共享并重新连接到新目录。

## Linux 独立二进制与 systemd

从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 下载 x86_64 或 aarch64 的 `.tar.gz` 与对应的 `.sha256`。在下载目录中运行 `sha256sum -c <压缩包>.sha256` 校验，再用 `tar -xzf <压缩包>` 解压（替换为实际文件名）。支持基线为 glibc 2.35+、Linux 5.15+（Ubuntu 22.04+、Debian 12+；不支持 musl 和 RHEL/Rocky 9 的 glibc 2.34）。OpenSSL、SQLite 和管理界面资源已内置。

长期运行时可参考随包附带的 [systemd 单元](../packaging/linux/rustle-sync.service)。把已校验的可执行文件安装至 `/usr/local/bin/rustle-sync`，创建专用非 root 用户及组 `rustle-sync`，并创建该账户及管理员可读的 `/etc/rustle-sync/config.json`（例如权限 0640）。将 `directory_root` 设为用户主目录之外的可写专用目录，例如 `/srv/rustle-sync`，仅授予必要访问权限。单元使用 `StateDirectory=rustle-sync` 并将管理端口保持在回环地址；如需跨主机同步可单独配置同步监听地址。审阅并安装示例至 `/etc/systemd/system/rustle-sync.service` 后，以管理员身份运行 `systemctl daemon-reload` 和 `systemctl enable --now rustle-sync.service`。通过 `journalctl -u rustle-sync.service` 查看日志。详见[安装包说明](../packaging/linux/README.md)。

## Docker Compose

把下面的内容保存为专用部署目录中的 `compose.yaml`。示例使用已发布的 Rust `v0.6.1` 镜像。不要使用 `v0.6.0`：该标签的 Linux `arm64` Rust 镜像发布有误。镜像以 UID/GID `10001` 运行，状态目录为 `/data`，启动命令为 `serve --config /config/rustle-sync.json --storage /data --listen 0.0.0.0:36481 --http 0.0.0.0:8888`。管理端口在容器内监听全部接口，以便 Docker 发布；宿主机发布应保持在回环地址。管理端口绑定非回环地址时必须提供凭据。镜像未定义 `HEALTHCHECK`，也不包含 `curl` 一类 HTTP 客户端。

```yaml
name: rustle-sync

services:
  daemon:
    image: ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
    container_name: rustle-sync
    restart: unless-stopped
    user: "10001:10001"
    ports:
      - "127.0.0.1:8888:8888"
      - "36481:36481/tcp"
      - "36481:36481/udp"
    volumes:
      - rustle-sync-data:/data
      - ./rustle-config/rustle-sync.json:/config/rustle-sync.json:ro
      - ./shares:/shares

volumes:
  rustle-sync-data:
```

首次启动前先创建配置文件和共享目录。UID `10001` 必须能读取配置并写入 `shares/`。若配置路径不存在，Docker 会把它挂成目录，守护进程无法启动。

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

打开 <http://127.0.0.1:8888/gui/>，使用用户名 `admin` 和生成的密码登录。`8888` 是管理端口，`36481` 是对端同步端口。在 Web UI 中添加共享时填写**容器内**路径，例如 `/shares/photos`。若改用 Python 镜像，把镜像改为 `ghcr.io/zhongkechen/rustle-sync-python:v0.6.1`，并使用独立状态卷。远程管理时保持回环发布，并使用 `ssh -N -L 8888:127.0.0.1:8888 user@node.example.com`。

新建命名卷会继承镜像中 `/data` 的所有权。若改用宿主机目录保存状态，请对该目录执行 `sudo chown -R 10001:10001`。守护进程还会绑定 UDP `3838` 做局域网发现。Docker 桥接网络通常无法可靠转发这些局域网报文；请使用已知同步地址、[自托管 Hub](rustle-sync-hub.zh-CN.md) 或主机网络。主机网络会停用 Compose 端口发布，因此如使用它，需把命令改为 `--http 127.0.0.1:8888`。

用 `docker compose logs -f daemon` 查看日志。排查连接时可在服务命令中加上 `--verbose`。升级前先停止服务，备份配置、状态卷和共享目录，修改镜像标签后再执行 `docker compose pull` 与 `docker compose up -d`。不要假定可以直接降级。复制 `/data` 前先停止守护进程；默认卷名是 `rustle-sync_rustle-sync-data`。状态副本可能包含可读取的密钥，见[威胁模型](threat-model.zh-CN.md)。

若界面无法打开，确认 `docker compose ps` 显示 `8888` 发布在 `127.0.0.1`，并且没有把 `8888` 当成对端端口。若对端一直离线，检查 TCP/UDP `36481`、已知主机和 NAT。若共享报告挂载缺失，恢复原来的绑定挂载。权限错误通常是因为宿主机目录仍属于当前登录账户。参见[创建或加入共享](rustle-sync-usage.zh-CN.md#创建或加入共享)。

## 启动配置

全部启动字段、类型、全新状态默认值及持久化设置请参见[配置参考](configuration-reference.zh-CN.md)。

使用 `rustle-sync serve --config /path/to/config.json` 加载配置文件。启动配置文件支持 JSONC 注释（`//` 和 `/* ... */`）。如需生成带注释的配置模板，或在启动前校验配置并输出去掉注释的标准 JSON，可运行：

```sh
rustle-sync serve --dump-sample-config > config.json
rustle-sync serve --config /path/to/config.json --print-config
```

以下路径为占位符，请换成你有权访问的目录：

```json
{
  "storage_path": "/path/to/state/rustle-sync",
  "directory_root": "/path/to/shares",
  "listening_address": "127.0.0.1",
  "listening_port": 36481,
  "folder_rescan_interval": 600,
  "download_limit": 0,
  "upload_limit": 0,
  "webui": {"listen": "127.0.0.1:8888"}
}
```

两种实现均在打开状态目录之前校验启动 JSON。标志使用 JSON 布尔值，端口及计数使用 JSON 整数，其余按文档使用字符串、对象或数组；可选字段应省略而非设置为 `null`。未知字段名（包括嵌套配置字段）、同时使用同一字段的两种别名及错误的字段类型都会被拒绝，并报告相应字段路径。合法的显式命令行选项仍优先于 JSON 设置。此校验仅针对启动配置，不涉及单独保存的共享状态或下载的 Hub 配置。

排查连接或重复传输问题时，可为 `rustle-sync serve` 传入 `--verbose` 输出更详细的连接、同步协调和入站文件提议摘要日志。分享日志片段前请先移除真实密钥、密码和令牌。

若需要非回环监听，须配置管理认证。可配置 `webui.login` 与密码，或为 REST 使用 `webui.api_key`；跨主机管理应使用 TLS 或受控隧道。不要将真实凭据提交到仓库。

管理请求有并发上限：每个守护进程最多同时接受 64 个管理连接，Rust 守护进程最多同时处理 16 个应用请求。已接受连接的读写空闲超时为 5 秒，TLS 握手在连接工作线程上执行，截止时间为 5 秒，而不是占用监听套接字。因此，停滞的客户端、未完成的上传或始终不开始的握手都不能卡住管理接口或优雅退出。长轮询事件请求会在解码查询参数和表单之后识别，包括经过百分号编码的 `action` 值。需要远程管理时，请使用受信网络或配置了限流的反向代理。

### 每个共享的并发出站连接

默认最多并发安排 **10** 个出站对端。可以在启动 JSON 顶层设置 `"max_parallel_peers": 4`，或在原启动命令上加 `--max-parallel-peers 4`。允许 **1–16**，命令行优先，修改后重启生效。此选项不限制显示的对端数量，不修改入站或守护进程的全局连接限制。

## POSIX 属主和权限

启动 JSON 顶层的 `posix_fs_acl_mode` 只接受下表中的整数。重启后对该守护进程的用户共享生效。更改设置不会重写已签名的历史版本。

| 模式 | 新签名的普通文件和子目录 | 接收已验证的 POSIX 记录时 |
| --- | --- | --- |
| `0`（默认） | 不添加属主和组记录 | 只使用权限位，不按远端身份更改属主或组 |
| `1` | 发送 UID、GID、权限及账号名称，查不到的名称留空 | 直接使用数字 UID 和 GID，要求两端编号含义一致 |
| `2` | 两个名称都能查到时才发送整条记录 | 按用户名和组名分别查找本地 UID 和 GID，查不到时不会改用远端编号 |

**仅在信任所有写入者时启用模式 1 或 2。** 写入者可指定本机账号，包括特权账号。未加密共享中的对端可见名称和编号，加密共享将记录放在加密元数据中。进程需有权设置目标属主和组，并在更改后仍能管理相应路径。请勿为同步不受信任的共享而提升进程权限。

缺少 POSIX 记录时沿用普通权限处理。启用映射后，记录无效、名称无法解析或设置属主失败都会使该版本安装失败。普通文件在替换前先完成属主和权限设置。Rustle 只使用低九位权限，保留文件的属主读权限和目录的属主读写执行权限。删除版本沿用之前的记录，删除时不更改属主。

此设置不映射共享根目录、符号链接、内部服务共享或仅保存密文的副本，也不安装具名用户、具名组或默认 ACL。

## 选择对端连接方式

- **同一网络：** 一端创建共享，另一端用密钥加入。可保留局域网发现，或在「已知对端」中填写可达的 IP 和同步端口。不要把 Web UI 的端口填成同步端口。
- **跨网络：** 只要一端可达，就可以添加已知地址直连。否则可用[自托管 Hub](rustle-sync-hub.zh-CN.md)提供发现和中继。Tracker 和中继需要主动启用，普通同步不依赖 Hub。
- **远程管理：** 让 Web UI 保持回环监听。从工作站运行 `ssh -N -L 8888:127.0.0.1:8888 user@node.example.com`，再访问本机的 `http://127.0.0.1:8888/gui/`。

### 隧道压缩

`tunnel_compress_stream` 是启动 JSON 的顶层选项，默认关闭。开启后本端可发送压缩隧道帧；双方不会协商是否支持，也不会自动回退到未压缩帧。如果任一对端不支持接收压缩帧，或无法确认其能力，请保持关闭。不支持的对端收到压缩帧时可能立即断开。遇到这种情况，可在 Rustle Sync 发送端设置 `"tunnel_compress_stream": false` 并重启。

### 在启动时加入共享

手动部署可用 Web UI。无人值守节点可给前面的 JSON 加上 `shared_folders` 数组。下例通过一个已知 TCP 地址加入测试共享；请替换示例地址和密钥。先创建目录，只让服务账户读取配置文件。

~~~json
{
  "shared_folders": [
    {
      "dir": "/path/to/shares/incoming",
      "secret": "PASTE_THE_READ_ONLY_TEST_KEY_HERE",
      "known_hosts": ["192.0.2.10:36481"],
      "search_lan": false
    }
  ]
}
~~~

这是可合并到前面配置的 JSON 片段。启动配置可直接登记非空目录，建议先用空目录验证，并在使用真实数据前核对密钥权限。已经保存在状态目录中的共享不会在每次启动时重建；调整已有共享请用 Web UI 或 API，不要把数组当作持续下发的配置。

## 接下来

节点运行后，请看[日常使用指南](rustle-sync-usage.zh-CN.md)，从创建共享、用密钥加入到双节点验证。需要自建发现、中继或链接落地页时，另看 [Hub 指南](rustle-sync-hub.zh-CN.md)。资产、信任边界与加固建议见[威胁模型](threat-model.zh-CN.md)。

[返回文档目录](../README.zh-CN.md#更多详细文档)

### Windows 桌面 Web UI 访问基础（开发中）

Windows 桌面启动器必须使用可信本地用户配置目录下独立的每用户目录，而非共享安装目录。
启动器基础在首次运行时可生成 256 位随机 API 密钥，并将其保存在采用仅当前用户可访问的受保护 Windows ACL 配置文件中。
已有文件不会被覆盖，验证失败时不会替换凭据。再次打开时使用相同的私有密钥；
共享 Web UI 已支持在认证对话框中输入 API 密钥。未来托盘应用应提供用户主动触发的显示或复制功能，
而不是将密钥放入 URL、进程参数、浏览器历史、日志或环境变量。Web UI 将输入的密钥保存在内存中，而不是浏览器存储中。

私有启动器模式仅传入配置文件名，将管理端点绑定至 IPv4 回环地址；
只有自己的子进程拥有已连接的端点、拒绝匿名 API 访问且接受所配置的密钥时，才返回 Web UI URL。
若端口被占用，不应连接到已有服务器，应选择未占用端口或报告冲突。
只接受格式与生成文件一致的、仅含 API 密钥的显式配置，不修改配置文件且须满足相同的私有 ACL 要求；
通用 JSONC 配置导入、显式 TLS 和仅 Basic 认证仍待实现。单独配置的 CLI 实例不受影响。
生成的文件丢失、损坏或 ACL 不安全时，应停止所管理的守护进程并显式恢复或重新配置凭据，
而不是静默覆盖重置。不要向其他账户泄露密钥，也不要将回环地址本身视为共享电脑上的访问隔离边界。

目前仅为启动器基础，而非已发布的 Windows 托盘或同步运行时。仍须验证两个普通 Windows 账户的访问隔离、
快速用户切换、注销、独立重启和升级。该设计不隔离 Windows 管理员或同一用户身份运行的进程，
回环 HTTP 也不能抵御特权流量截获。
