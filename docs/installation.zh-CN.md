# 安装与部署

[English](installation.md) | 简体中文

本文介绍全部安装渠道，以及如何运行和部署守护进程。最快体验路径（Docker 与 macOS Apple Silicon 的 Homebrew 安装）请参见 [README 快速开始](../README.zh-CN.md#快速开始)。启动 JSON 格式见[配置指南](configuration.zh-CN.md)。

从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 选择已发布的版本，各安装渠道应使用相同的发布版本。以下命令以 `v0.6.1` 为例，请替换为实际发布的版本，并仅使用该版本已提供的安装包和镜像。

> 稳定版 `v0.6.1` 支持 Linux（`x86_64` 与 `aarch64`）及 Apple Silicon macOS（`arm64`）。同步重要数据前请先备份；在不同实现之间测试切换时请使用独立状态卷。实验性功能和预发布版不代表稳定版本兼容承诺。

## 选择安装方式

各设备尽量选择同一个已发布版本。生产环境推荐 Rust 实现；Python 实现也提供守护进程、Web UI、Hub 和一次性 CLI，适合脚本调用。两端共用 v1 SQLite 基础格式，但将已停止的节点切换到另一实现之前，必须先对实际部署版本[验证双向切换](development.zh-CN.md#验证本地存储)。切勿让两个守护进程同时使用同一状态卷。

| 运行环境 | 安装方式 |
| --- | --- |
| Linux AMD64 / ARM64，无需开发工具 | [Linux 独立二进制](#linux-独立二进制)（推荐） |
| Apple Silicon Mac 桌面 | [macOS 应用及内置 CLI](#macos-应用仅支持-m-系列处理器) |
| Linux/macOS，使用 Python | [Python 包（PyPI）](#python-包pypi) |
| 自行编译原生程序 | [Rust 包（crates.io）](#rust-包cratesio) 或[源码构建](development.zh-CN.md#开发入口) |
| Linux 容器 | [容器镜像](#容器镜像) 与 [Docker Compose](#docker-compose) |
| Homebrew | [Homebrew](#homebrewmacos-与-linux)：适用于 Apple Silicon 的菜单栏应用 cask，以及适用于 macOS 和 Linux 的独立 Rust CLI formula |
| Windows | 原生支持仍在[单独跟踪](https://github.com/zhongkechen/rustle-sync/issues/109)，目前尚非受支持的部署目标 |

下载压缩包后先校验配套 SHA-256，再运行 `rustle-sync --version` 确认安装。若安装了 macOS 应用，可从菜单栏打开 Web UI，或用绝对路径调用内置程序。对于预发布版及实验功能，先用独立测试数据验证所需流程。

## 安装渠道

### Linux 独立二进制

从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 下载匹配架构的 `rustle-sync-<版本>-linux-x86_64.tar.gz` 或 `rustle-sync-<版本>-linux-aarch64.tar.gz` 及其 `.sha256` 文件，放在同一目录。无需另装 Rust、OpenSSL 或 SQLite，Web UI 也已内置。支持基线为 glibc 2.35、Linux 内核 5.15 或以上（Ubuntu 22.04+、Debian 12+）；不支持 musl 或 RHEL/Rocky 9 的 glibc 2.34。

```sh
version=0.6.1
arch=$(uname -m)  # x86_64 或 aarch64
archive="rustle-sync-$version-linux-$arch.tar.gz"
sha256sum -c "$archive.sha256" &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 0755 "${archive%.tar.gz}/rustle-sync" "$HOME/.local/bin/rustle-sync" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rustle-sync --version
```

请将 `$HOME/.local/bin` 加入 shell 的 `PATH`。随包提供非 root systemd 服务示例，参见[Linux 独立二进制与 systemd](#linux-独立二进制与-systemd)。

### macOS 应用（仅支持 M 系列处理器）

如果所选版本提供 Apple Silicon 安装包，从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 下载 `rustle-sync-<版本>-macos-arm64.dmg` 及其 `.sha256` 文件。在下载目录校验后再打开 DMG：

```sh
shasum -a 256 -c rustle-sync-0.6.1-macos-arm64.dmg.sha256
```

将 `Rustle Sync.app` 拖入「应用程序」并启动。菜单栏应用的管理端口只绑定回环地址，内置 CLI 位于 `/Applications/Rustle Sync.app/Contents/MacOS/rustle-sync`。

- **配置与日志：** 状态数据与 `config.json` 位于 `~/Library/Application Support/Rustle Sync`（首次启动且尚无配置时会自动生成带注释的 `config.json` 模板）；日志位于 `~/Library/Logs/Rustle Sync/daemon.log`（超过 5 MiB 自动轮转到 `daemon.log.1`）。如需自定义端口或启用 `webui.force_https`（支持本地自签名 `ssl_certificate`），修改 `config.json` 后从菜单重启守护进程。
- **快捷控制：** 菜单栏每五秒刷新本机状态，显示暂停、错误、近期文件传输活动（空闲不代表所有文件均已同步）、活跃共享及各共享在线对端数。可选择 **Pause Sync** / **Resume Sync** 暂停或恢复全局同步，通过 **Shares** 子菜单打开本地目录或重扫未暂停的普通共享，并通过 **Status & Diagnostics** 查看未确认告警。如果管理接口启用了认证，原生快捷控制会停用，提示前往 Web UI 登录并管理同步；菜单栏不读取或保存认证凭据。
- **选择性同步占位符：** 打开 `.rsls` 占位文件会启动或唤起 `Rustle Sync.app`，并在 Web UI 中定位到对应共享视图以便发起下载（打开占位符不会自动下载文件）。
- **开机自启与异常恢复：** 可通过菜单栏 **Launch at Login** 开关按用户配置 LaunchAgent（`~/Library/LaunchAgents/io.github.zhongkechen.rustle-sync.plist`）。守护进程异常退出时会自动按退避间隔有限重试，系统休眠唤醒后也会重新检查并恢复。
- **macOS 权限指引：** 如系统拦截对「桌面」「文稿」「下载」、外置磁盘或局域网发现的访问，请在「系统设置 → 隐私与安全性」中为 Rustle Sync 开启「文件和文件夹」（或「完全磁盘访问权限」）与「本地网络」，然后点击 **Restart Daemon**。目录暂时不可访问时，已有文件与同步历史不会被删除。

### Homebrew（macOS 与 Linux）

[项目 tap](https://github.com/zhongkechen/homebrew-tap) 自 `v0.6.0` 起分发已验证的稳定版。预发布请继续使用直接下载或软件包安装方式。

```sh
# Apple Silicon macOS 应用（可选）
brew install --cask zhongkechen/tap/rustle-sync

# Apple Silicon macOS 或 Linux 独立 Rust CLI（可选）
brew install --formula zhongkechen/tap/rustle-sync-cli
rustle-sync --version
rustle-sync cli --help
brew services start zhongkechen/tap/rustle-sync-cli  # 仅在需要后台守护进程时执行
brew services list
brew services stop zhongkechen/tap/rustle-sync-cli
```

项目 cask 可分发未经 Apple 公证的 ad-hoc 签名应用。若 macOS 阻止首次启动，请核对官方发布来源和 SHA-256，仅在确认可信后通过「隐私与安全性」中的「仍要打开」单独授权应用。不要全局关闭 Gatekeeper。参见 [Apple 官方说明](https://support.apple.com/zh-cn/102445)。

Formula 安装 `rustle-sync`，菜单栏应用继续使用其内置 CLI。若已有 Python CLI，使用 `command -v rustle-sync` 检查 PATH，或显式调用 `$(brew --prefix)/bin/rustle-sync`。独立服务的状态目录为 `$(brew --prefix)/var/rustle-sync-cli`，配置文件为 `$(brew --prefix)/etc/rustle-sync-cli/config.json`，日志位于 `$(brew --prefix)/var/log/rustle-sync-cli.log`。默认管理地址为 [127.0.0.1:8889](http://127.0.0.1:8889/gui/)，同步监听端口为 36482，与应用默认端口 8888/36481 分开。管理地址应保持为回环地址；按需修改服务配置并重启。如同时运行两个守护进程，应使用不同状态目录及监听端口，不得同时使用同一共享或状态卷。

使用 `brew upgrade --cask zhongkechen/tap/rustle-sync` 或 `brew upgrade --formula zhongkechen/tap/rustle-sync-cli` 升级。升级独立服务前先停止它，升级后按需启动。永久卸载应用前退出应用并关闭登录时启动，执行 `brew uninstall --cask zhongkechen/tap/rustle-sync`。独立 CLI 须先停止服务，再执行 `brew uninstall --formula zhongkechen/tap/rustle-sync-cli`。正常卸载不会主动删除配置、设备状态或同步文件；升级前应备份状态，无需为卸载而删除状态卷。

发布门控及剩余验收参见[维护者指南](../packaging/homebrew/README.zh-CN.md)。

### Python 包（PyPI）

在 Linux 或 macOS 上使用 Python 3.13 或更新版本及支持 PSK 的 OpenSSL 构建，在虚拟环境中安装已发布的包：

```sh
python3 -c 'import ssl; assert ssl.HAS_PSK'
python3 -m venv .rustle-venv
. .rustle-venv/bin/activate
python3 -m pip install 'rustle-sync==0.6.1'
rustle-sync --version
```

可用版本参见 [PyPI 项目](https://pypi.org/project/rustle-sync/)（预发布版使用 PEP 440 版本号，例如 `0.5.0a2`）。

### Rust 包（crates.io）

如需自行编译发布版 crate，请使用稳定版 Rust、C 工具链、pkg-config 和 OpenSSL 开发头文件及库，从 [crates.io](https://crates.io/crates/rustle-sync) 安装：

```sh
cargo install --locked --version '=0.6.1' rustle-sync
rustle-sync --version
```

如需从开发分支源码构建，而非安装已发布版本，参见[本地开发与测试](development.zh-CN.md#开发入口)。

### 容器镜像

可直接使用的 `ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1`（推荐）与 `ghcr.io/zhongkechen/rustle-sync-python:v0.6.1` 启动命令请参见 [README 快速开始 — 安装](../README.zh-CN.md#安装)。这些命令使用主机网络，以便局域网发现正常工作，并传入 `--http 127.0.0.1:8888`，让默认无密码的 Web UI 只在本机可访问。主机网络仅在 Linux 上得到完整支持；Docker Desktop 在 macOS 和 Windows 上的网络模型不同。镜像的默认启动命令仍在 `0.0.0.0:8888` 监听，以便在桥接网络上由 Docker 发布该端口。可重启的 Compose 部署见 [Docker Compose](#docker-compose)。

## 运行模式

### 守护进程模式

请先通过上文安装渠道在 Linux 或 Apple Silicon macOS 上安装 Rustle Sync，或从仓库源码构建（Python 可运行 `python3 -m pip install ./python`；原生构建见 [Rust 守护进程指南](../rust/README.md)）。为每个节点指定单独的状态目录。

启动常驻同步节点，然后打开 [Web 管理界面](http://127.0.0.1:8888/gui/)：

```sh
rustle-sync serve --storage ./.rustle-sync --listen 0.0.0.0:36481 --http 127.0.0.1:8888
```

仅本机访问的首次启动可以使用：

```sh
rustle-sync serve --storage "$PWD/.rustle-sync" --listen 127.0.0.1:36481 --http 127.0.0.1:8888
```

`--listen` 是对端同步地址。回环示例只允许本机连接；跨主机同步时改为你控制的网卡地址。`--http` 是管理接口和 Web UI 地址，默认是 `127.0.0.1:8888`。打开 `http://127.0.0.1:8888/gui/` 可以管理共享、查看对端和恢复历史版本。管理接口建议保持回环监听，不直接暴露到公网。重启时复用 `--storage`，并确保状态目录仅服务账户可读写。

也可通过 `rustle-sync serve --config /path/to/config.json` 加载 JSON 配置。校验与管理认证见[启动配置](#启动配置)，文件格式见[配置指南](configuration.zh-CN.md)。

### 挂载丢失保护

对于可写共享，守护进程会记录配置路径实际对应的目录。若磁盘卸载，或同一路径下出现了另一个目录，守护进程会停止扫描该共享，不会传播删除。恢复原挂载后可继续同步。如果是有意将数据迁移到新目录或文件系统，请先确认文件完整，再断开共享并重新连接到新目录。

自托管对端发现、中继和分享链接落地页见 [Hub 指南](rustle-sync-hub.zh-CN.md)。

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

## Linux 独立二进制与 systemd

从 [GitHub Releases](https://github.com/zhongkechen/rustle-sync/releases) 下载 x86_64 或 aarch64 的 `.tar.gz` 与对应的 `.sha256`。在下载目录中运行 `sha256sum -c <压缩包>.sha256` 校验，再用 `tar -xzf <压缩包>` 解压（替换为实际文件名）。支持基线为 glibc 2.35+、Linux 5.15+（Ubuntu 22.04+、Debian 12+；不支持 musl 和 RHEL/Rocky 9 的 glibc 2.34）。OpenSSL、SQLite 和管理界面资源已内置。上文[Linux 独立二进制](#linux-独立二进制)给出了同一压缩包的用户目录安装方式。

长期运行时可参考随包附带的 [systemd 单元](../packaging/linux/rustle-sync.service)。把已校验的可执行文件安装至 `/usr/local/bin/rustle-sync`，创建专用非 root 用户及组 `rustle-sync`，并创建该账户及管理员可读的 `/etc/rustle-sync/config.json`（例如权限 0640）。将 `directory_root` 设为用户主目录之外的可写专用目录，例如 `/srv/rustle-sync`，仅授予必要访问权限。单元使用 `StateDirectory=rustle-sync` 并将管理端口保持在回环地址；如需跨主机同步可单独配置同步监听地址。审阅并安装示例至 `/etc/systemd/system/rustle-sync.service` 后，以管理员身份运行 `systemctl daemon-reload` 和 `systemctl enable --now rustle-sync.service`。通过 `journalctl -u rustle-sync.service` 查看日志。详见[安装包说明](../packaging/linux/README.md)。

## Docker Compose

把下面的内容保存为专用部署目录中的 `compose.yaml`。示例使用已发布的 Rust `v0.6.1` 镜像。不要使用 `v0.6.0`：该标签的 Linux `arm64` Rust 镜像发布有误。镜像以 UID/GID `10001` 运行，状态目录为 `/data`。已发布的 `v0.6.1` 镜像启动命令为 `serve --config /config/rustle-sync.json --storage /data --listen 0.0.0.0:36481 --http 0.0.0.0:8888`，但该标签不包含 `/config/rustle-sync.json`，守护进程会退出。本示例省略 `--config`。本示例使用主机网络，以便局域网发现正常工作。主机网络会忽略 Compose 端口发布，因此命令把管理接口绑定到 `127.0.0.1:8888`。Web UI 默认无密码，与 macOS 应用一致。主机网络仅在 Linux 上得到完整支持；Docker Desktop 在 macOS 和 Windows 上的网络模型不同。镜像未定义 `HEALTHCHECK`，也不包含 `curl` 一类 HTTP 客户端。

```yaml
name: rustle-sync

services:
  daemon:
    image: ghcr.io/zhongkechen/rustle-sync-rust:v0.6.1
    container_name: rustle-sync
    restart: unless-stopped
    user: "10001:10001"
    network_mode: host
    command:
      - serve
      - --storage
      - /data
      - --listen
      - 0.0.0.0:36481
      - --http
      - 127.0.0.1:8888
    volumes:
      - rustle-sync-data:/data
      - ./shares:/shares

volumes:
  rustle-sync-data:
```

首次启动前先创建共享目录。UID `10001` 必须能写入 `shares/`。如需加载自定义启动文件，先创建 `rustle-config/rustle-sync.json` 并挂载到 `/config/rustle-sync.json`；若配置路径不存在，Docker 会把它挂成目录，守护进程无法启动。

```sh
install -d shares
sudo chown 10001:10001 shares
docker compose up -d
```

打开 <http://127.0.0.1:8888/gui/>。Web UI 默认无密码。`8888` 是管理端口，`36481` 是对端同步端口。在 Web UI 中添加共享时填写**容器内**路径，例如 `/shares/photos`。若改用 Python 镜像，把镜像改为 `ghcr.io/zhongkechen/rustle-sync-python:v0.6.1`，并使用独立状态卷。远程管理时保持回环绑定，并使用 `ssh -N -L 8888:127.0.0.1:8888 user@node.example.com`。若把 Web UI 暴露到本机或可信网络之外，请在挂载的配置中设置密码，例如 `"webui":{"login":"admin","password":"replace-with-a-private-password"}`。

新建命名卷会继承镜像中 `/data` 的所有权。若改用宿主机目录保存状态，请对该目录执行 `sudo chown -R 10001:10001`。守护进程还会绑定 UDP `3838` 做局域网发现。主机网络可以让这些局域网报文到达守护进程。若改用桥接网络，请发布 `127.0.0.1:8888:8888` 和对端端口，并保留默认的 `--http 0.0.0.0:8888`，以便 Docker 转发管理端口。

用 `docker compose logs -f daemon` 查看日志。排查连接时可在服务命令中加上 `--verbose`。升级前先停止服务，备份配置、状态卷和共享目录，修改镜像标签后再执行 `docker compose pull` 与 `docker compose up -d`。不要假定可以直接降级。复制 `/data` 前先停止守护进程；默认卷名是 `rustle-sync_rustle-sync-data`。状态副本可能包含可读取的密钥，见[威胁模型](threat-model.zh-CN.md)。

若界面无法打开，确认守护进程正在监听 `127.0.0.1:8888`，并且没有把 `8888` 当成对端端口。若对端一直离线，检查 TCP/UDP `36481`、已知主机和 NAT。若共享报告挂载缺失，恢复原来的绑定挂载。权限错误通常是因为宿主机目录仍属于当前登录账户。参见[创建或加入共享](rustle-sync-usage.zh-CN.md#创建或加入共享)。

## 启动配置

文件位置、JSONC 语法、优先级、凭据、重载行为、带注释示例，以及全部启动字段、类型、全新状态默认值和持久化设置，见[配置指南](configuration.zh-CN.md)。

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

若需要非回环监听，须配置管理认证。官方容器镜像除外。可配置 `webui.login` 与密码，或为 REST 使用 `webui.api_key`；跨主机管理应使用 TLS 或受控隧道。不要将真实凭据提交到仓库。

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
- **跨网络：** 只要一端可达，就可以添加已知地址直连。Tracker 和中继需要主动启用，普通同步不依赖单独的发现服务。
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

## 端口、状态目录与数据目录

每个正在运行的守护进程都应使用独立状态目录。切勿让两个守护进程同时使用同一状态卷，也不要在两个守护进程中同时启动同一共享。

| 部署方式 | 常用状态目录 | 常用配置文件 |
| --- | --- | --- |
| 交互式 `serve` | `--storage` 或 JSON `storage_path`（默认是工作目录下的 `.rustle-sync`） | 通过 `--config` 传入的路径；`serve` 不会搜索默认配置文件 |
| systemd 单元 | `/var/lib/rustle-sync`（`StateDirectory=rustle-sync`） | `/etc/rustle-sync/config.json` |
| Homebrew formula 服务 | `$(brew --prefix)/var/rustle-sync-cli` | `$(brew --prefix)/etc/rustle-sync-cli/config.json` |
| macOS 应用 | `~/Library/Application Support/Rustle Sync` | 该目录中的 `config.json` |
| 官方容器镜像 | `/data` | `/config/rustle-sync.json` |

状态目录和配置文件仅允许服务账户与管理员访问。共享目录位于状态卷之外；将 `directory_root` 设为该服务应当管理的文件夹。共享根目录的 `.sync` 元数据（包括 `.sync/ID`）应随共享一起保留。

| 监听服务 | 常用端口 | 开放范围 |
| --- | --- | --- |
| 同步 | TCP/UDP 36481 | 预期对端可达 |
| 局域网发现 | UDP 3838 | 仅局域网 |
| 管理 | TCP 8888 | 默认回环；远程访问使用受控隧道 |

实际端口取决于配置；无需在公网开放所有这些端口。管理 HTTP 端口不是对端同步端口。

## 升级与备份

同步不是备份：有写权限的节点删除文件可能传播到其他对端。请为重要文件和完整状态卷保留独立、可回溯版本的备份。

升级前正常停止守护进程（如 systemd 服务、应用或容器），在停止期间制作配置文件、私有状态目录和全部受管理文件及副本元数据的一致备份。像保护凭据一样保护状态副本。通过所选渠道安装对应版本并校验程序版本，使用原状态与挂载路径重新启动。确认设备身份、共享状态、对端连接以及文件内容后，再用于重要数据。如需回滚，先停止新版本，使用升级前对应备份，而不是假定可直接降级。

各渠道的升级命令见 [Homebrew](#homebrewmacos-与-linux) 和 [Docker Compose](#docker-compose)。

## 问题排查

- 若 Web UI 无法打开，确认管理监听地址，并在管理端口打开 `/gui/`，不要使用对端同步端口。
- 若对端一直离线，检查同步监听、已知主机、局域网发现、NAT，以及共享是否启用了 Tracker/Relay。
- 若共享报告根目录无法访问或已被替换，请恢复原挂载，不要生成新的标记或删除状态。参见[挂载丢失保护](#挂载丢失保护)。
- 排查连接时可传入 `--verbose`。分享日志摘录前先检查并去除凭据。
- Compose 相关检查见 [Docker Compose](#docker-compose)。共享流程检查见[排查与报告同步问题](rustle-sync-usage.zh-CN.md#排查与报告同步问题)。

### 对端一直离线或只显示「已发现」

- **现象：** 对端始终无法上线，或标准共享中只显示为「已发现」（见[查看共享的对端](rustle-sync-usage.zh-CN.md#查看共享的对端)）。
- **可能原因：** 节点能看到局域网、Tracker 或 DHT 候选地址，但无法建立同步会话；仅被发现并不代表对端可达。
- **解决方法：** 确认两端守护进程都在运行同一共享，且共享未被暂停。同一网络内请保持局域网发现开启，并允许本机 UDP `3838`。确保同步端口（默认 TCP/UDP `36481`）可被对端访问，未被防火墙或 NAT 拦截。在「已知对端」中填写对端地址和同步端口，例如 `192.0.2.10:36481`，不要填 Web UI 端口。跨网络且没有可直连的对端时，在共享中启用 Tracker 或中继。见[选择对端连接方式](#选择对端连接方式)。

### Docker 卷或共享目录不可写

- **现象：** 容器退出，或打开状态卷、共享目录时日志出现权限错误。
- **可能原因：** 镜像以 UID/GID `10001` 运行，但绑定挂载的宿主机目录仍属于当前登录账户。
- **解决方法：** 首次启动前先创建目录，并让 UID/GID `10001` 能访问，例如先运行 `install -d shares`，再运行 `sudo chown 10001:10001 shares`。若状态目录使用绑定挂载，对该目录运行 `sudo chown -R 10001:10001`。不要把目录设为所有人可写。见 [Docker Compose](#docker-compose)。

### 把 Web UI 端口与同步端口混淆

- **现象：** Web UI 无法打开，或按地址添加的对端始终无法连接。
- **可能原因：** 管理端口与同步端口填反了。默认 Web UI 位于管理端口 `8888` 的 `http://127.0.0.1:8888/gui/`，对端则通过 `36481` 同步。
- **解决方法：** 在浏览器中用管理端口打开 `/gui/`；在「已知对端」和防火墙规则中使用同步端口。实际端口取决于配置。见[端口、状态目录与数据目录](#端口状态目录与数据目录)。

## 接下来

节点运行后，请看[日常使用指南](rustle-sync-usage.zh-CN.md)，从创建共享、用密钥加入到双节点验证。资产、信任边界与加固建议见[威胁模型](threat-model.zh-CN.md)。

[返回文档目录](../README.zh-CN.md#更多详细文档)
