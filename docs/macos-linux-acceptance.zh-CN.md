# macOS / Linux 实机验收清单

[English](macos-linux-acceptance.md) | 简体中文

此清单用于 [issue #91](https://github.com/zhongkechen/rustle-sync/issues/91) 及每个候选发布版本。它是操作流程，**不是测试通过的报告**。请在末尾表格记录实际结果。未取得跨主机、已安装 App 和最低系统版本的实测证据前，不应关闭该 issue。

[通用 E2E 矩阵](development.zh-CN.md#端到端测试) 在 Linux 上运行四种 Rust/Python 组合，在 macOS 上运行两种混合组合，但同一用例的两端在同一操作系统上，LAN 夹具也使用回环地址。[DMG 构建脚本](../packaging/macos/build-dmg.sh) 验证两个 ARM64 可执行文件、系统库依赖和签名，挂载 DMG 后复制 App，使用临时状态启动并验证固定自签名证书的 HTTPS 就绪检查、自定义端口、实时菜单控制、需要认证的状态和 SIGTERM 退出。这些检查不能证明跨主机传输、真实网络切换、通过 Finder 安装或在最低受支持 macOS 上经过 Gatekeeper 首次启动成功。

## 1. 准备两台独立主机

- 使用一次性本地账户的 Apple Silicon Mac 及单独的 Linux 主机（Linux 可为真正桥接到测试网卡的虚拟机，需记录区别）。不要使用个人账户、生产数据卷、不可信公共 Wi-Fi 或共享 CI runner 账户进行桌面测试。
- 采用隔离且可信的测试局域网，不配置公网端口转发。仅允许两台测试主机间所选 TCP 同步端口，以及 LAN 用例的共用 UDP 发现端口。两端管理接口始终只绑定回环地址。不要关闭防火墙、Gatekeeper、SIP 或系统全局隐私保护。
- 记录确切源代码提交或发布标签、两端可执行文件版本及产物 SHA-256、操作系统版本及构建号（Mac 执行 `sw_vers`，Linux 执行 `uname -sr` 和 `cat /etc/os-release`）、`uname -m`、文件系统与挂载选项、实际大小写敏感性、传输机制和网络拓扑。参考[构建与安装指南](development.zh-CN.md)或[经校验的发布产物](installation.zh-CN.md)。验证 Python 环境满足支持的版本和 SSL PSK 要求。Mac 还应验证 App 内附带的 Rust 可执行文件。
- 每种组合及每种 LAN 模式均使用全新**空**共享、独立状态目录及新密钥。不得将正在运行的状态卷或共享的 `.sync/ID` 复制到另一台主机。删除或重命名仅针对合成测试文件。

在**每台**主机的新终端中执行以下命令，将 CLI 设置为所选已安装可执行文件的绝对路径（Python 使用虚拟环境的 `bin/rustle-sync`）：

```sh
umask 077
LAB="$(mktemp -d "$HOME/rustle-accept.XXXXXX")"
mkdir "$LAB/state" "$LAB/shares" "$LAB/shares/sync" "$LAB/shares/stage"
SHARE="$LAB/shares/sync"
CLI="/absolute/path/to/rustle-sync"
"$CLI" --version
printf '%s\n' "$LAB/shares" "$SHARE"
```

将以下内容保存为 `$LAB/config.json`，权限设为 0600。用输出的测试共享**父目录**绝对路径替换示例路径（必要时按 JSON 规则转义）；将监听地址换为本机真实测试 IPv4 地址（示例仅为文档保留地址）。选择空闲端口，两端同步端口可不同。五秒周期扫描便于验证挂载丢失时的扫描机会。

```json
{
  "directory_root": "/absolute/path/to/rustle-accept.example/shares",
  "listening_address": "192.0.2.10",
  "listening_port": 36481,
  "webui": {"listen": "127.0.0.1:19190"},
  "folder_rescan_interval": 5,
  "lan_discovery": false,
  "lan_discovery_mode": 1,
  "lan_port": 38381,
  "bind_interface": "192.0.2.10",
  "enable_dht": false,
  "enable_utp": false,
  "tunnel_protocols": ["tcp"],
  "use_upnp": false,
  "posix_fs_acl_mode": 0
}
```

校验配置并启动进程，保留在前台以查看启动错误。在相同主机的第二个终端执行文件系统和本地 API 命令（沿用相同的 `LAB` 和 `SHARE` 值）。重启时，在前台进程按 Ctrl-C 并等待停止，再使用相同命令及状态目录。

```sh
"$CLI" serve --config "$LAB/config.json" --print-config >/dev/null
"$CLI" serve --config "$LAB/config.json" --storage "$LAB/state" --verbose
```

两台主机分别访问本地 `http://127.0.0.1:19190/gui/`。在 Mac 选择 **添加共享目录 → 新建共享**，选择 A/B（v2）、`$SHARE`，关闭 LAN/DHT/Tracker/Relay，不勾选选择性同步或允许非空目录 (force)。在 **密钥与设置** 中通过私密方式将 A 密钥传给 Linux；在 Linux 选择 **添加共享目录 → 通过密钥或链接加入**，使用自己的空 `$SHARE`。双方均在**已知主机**填入对方测试网的**同步**地址，确认启用使用已知主机，且未勾选选择性同步和允许非空目录。不要将密钥粘贴到终端或命令行、日志、issue 或报告。参见[创建和加入指南](rustle-sync-usage.zh-CN.md)。

通过 `GET /api/v2/folders` 获取本机准确的共享 ID，并在两端分别替换 `FID`（ID 不必相同）。以下请求仅用于不需要认证的一次性**回环**管理会话；已启用认证时改用登录后的 Web UI。原始应答和守护进程日志仅供私下诊断。

```sh
API=http://127.0.0.1:19190/api/v2
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/client"
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/folders"
FID=replace_with_this_hosts_folder_id
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/folders/$FID/prefs"
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/folders/$FID/knownhosts"
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/folders/$FID/peers"
```

传输期间应确认预期地址、经过认证的在线对端以及 TCP 传输机制。仅发现地址或菜单空闲不等于同步成功。管理请求必须留在被检查的主机上。

## 2. 跨主机传输与重启矩阵

对 Linux/Mac 的 Python/Python、Python/Rust、Rust/Python、Rust/Rust 四种组合分别执行以下流程。每组两端均应发布文件并接收准确字节。若需声明 D/E/F 和 G/H 的支持，则另外使用 D-to-D 和 G-to-G 读写共享验证明文传输；不得从 A/B 推断这些格式功能。若需声明只读覆盖，则另外用 B、E、H 密钥接收并检查权限。

1. 在 Mac 创建多分片文件，在共享外的同一文件系统暂存，再原子移动到共享内；另创建空文件与嵌套普通 Unicode 文件。以下命令在第二个终端执行（`LAB`、`SHARE` 指向一次性目录）：

   ```sh
   dd if=/dev/urandom of="$LAB/shares/stage/mac.bin" bs=1048576 count=8
   chmod 0640 "$LAB/shares/stage/mac.bin"
   touch -t 202601010102.03 "$LAB/shares/stage/mac.bin"
   mv "$LAB/shares/stage/mac.bin" "$SHARE/mac.bin"
   mkdir "$SHARE/nested"
   printf 'test UTF-8 bytes\n' > "$SHARE/nested/文件.txt"
   touch "$SHARE/empty"
   ```

2. 在空闲测试网络上每次基线传输最多等待 120 秒。使用共享的文件、对端页查看进度，随后分别对两端**实际文件系统**的每个文件比较 SHA-256，而非仅依据索引或进度数值。Mac 执行 `shasum -a 256 "$SHARE/mac.bin" "$SHARE/nested/文件.txt" "$SHARE/empty"`；Linux 使用 `sha256sum`，参数相同。验证空文件长度为零、嵌套文件名正确列出。在 Mac 执行 `stat -f '%Lp %m' "$SHARE/mac.bin"`，Linux 执行 `stat -c '%a %Y' "$SHARE/mac.bin"`；若文件系统支持，比较预期 640（八进制）权限与源文件的 epoch 修改时间。不要强求 UID/GID 相等或给予 root 权限：`posix_fs_acl_mode=0`。不支持的元数据单独记录而非算作通过。如需测试命名 xattr 或所有者映射，另用独立夹具并遵循[元数据说明](rustle-sync-usage.zh-CN.md)及 [POSIX 配置](installation.zh-CN.md#posix-属主和权限)。
3. 在 Linux 重复创建和暂存新的 8 MiB `linux.bin` 并发布，验证 Mac 实际文件哈希；另暂存不同内容进行替换，再比较。检查首个 Mac 文件仍不变。基线场景中不要在新文件初次下载时替换它。
4. 在 Linux 将 `linux.bin` 改名为 `renamed.bin`，要求 Mac 目录列表仅显示新名称且哈希不变。在 Mac 删除测试文件 `renamed.bin`（此共享有意设为读写），要求 Linux 文件消失且 `mac.bin` 内容不变。记录两项操作，区分本地归档与活动文件。
5. **只停止 Mac**，从 Linux 暂存并发布新 `offline.bin`，再用原状态启动 Mac。要求新文件哈希一致、共享及对端身份保持不变、已删除路径不会复活。再反向重复（停止 Linux，在 Mac 发布新的内容）；两端重扫及再次重启后核对完整预期活动文件列表（排除内部 `.sync`）、哈希和删除状态。

超时则记录失败阶段、耗时、两端当前实际内容及脱敏后的诊断。不得通过手工复制缺失文件、重置状态、延长超时或偷偷切换路径让测试通过。

## 3. 原生文件名、可移动介质及安全恢复

使用独立的一次性共享及数据卷。两种被测后端均执行适用方向；记录真实卷行为，不假定 APFS 或 Linux 总是大小写敏感。可在磁盘工具新建普通 APFS 和区分大小写的 APFS 空镜像；删除镜像文件前先正常卸载。不要格式化、强制卸载或改动任何现有用户磁盘。

- 在确认区分大小写的 Linux 源端（先在非共享测试目录尝试两种大小写文件名）发布 `README.md` 并等待 Mac 收到。再发布含不同内容的 `Readme.md` 和一个无关普通文件。区分大小写的目标应收到两个独立文件及其哈希。否则应报等价文件名冲突，保留原目标文件准确内容及源端两个版本，同时继续同步无关文件。在 Linux 将第二个源文件改名为 `other.md`，重扫后核对两个文件及恢复结果。将 `foo.txt` 仅改变大小写为 `Foo.txt` 再重启，使用真实目录列表（例如 `ls -1a "$SHARE"`）确认拼写，不能仅检测路径存在，因为不区分大小写的卷会把它们视为同一路径。
- 在备用可移动磁盘或挂载的一次性磁盘镜像上登记实际共享目录（位于卷根目录下），状态存于另一固定卷。将 `directory_root` 设为包含挂载点的固定测试专用父目录，而不是会消失的共享根；对于默认 macOS 可移动挂载路径，仅在其他用户卷均断开后使用 `/Volumes`。让只读对端收到 `keep.bin` 并比较哈希。在可写拥有者守护进程运行时正常推出/卸载可移动卷，让共享路径消失或成为空挂载点。不要强制卸载正在使用的卷，这种情况记录为阻塞。保持对端在线，必须看到根目录身份或挂载丢失诊断。在至少两个扫描周期及卷缺失时的一次重启期间，验证对端文件、哈希和活动列表均不变（无签名删除）。实际未卸载不能算通过。
- 在原路径重新挂载**同一个**卷及原目录，保留原 `.sync/ID`，独立核对原始数据。具有持久身份信息的 APFS（Linux 支持 ext4/XFS/Btrfs）仅设备号改变时应可自动恢复，无需重新登记。如果卷身份不受支持或旧登记无法证明连续性，则记录安全拒绝。仅在验证原数据后，必要时按[断开和重新连接指南](rustle-sync-usage.zh-CN.md)对原目录显式执行一次；人工恢复与自动恢复分别记录。不得将 ID 复制到新的空目录。要求共享错误消失、原文件不变、新的真实修改传播到对端。
- 在独立测试共享中通过 UI **断开共享**，验证重启后现有文件仍保留；重连**同一已验证**目录，要求两端文件及新修改同步正确。不得用断开操作掩盖挂载丢失故障。
- 记录 exFAT 等可移动介质的文件系统能力。若不支持安全原子安装，应安全拒绝且无部分文件、无覆盖现有文件；这只证明安全拒绝而不是完整同步成功。对于支持的原生介质，重复复制、替换、核对及重启。实际可移动硬件、磁盘镜像及合成身份测试分别记录。

## 4. 实际 LAN 发现及网络变更

在同一隔离局域网使用不同于直连用例的**全新**状态及密钥，防止旧会话提供现有连接或已知地址。保持 UPnP、DHT、Tracker、Relay、uTP 关闭。两端不得配置已知主机或 Hub，并核实已知主机列表为空。两端设置 `lan_discovery: true`、相同且空闲的 `lan_port: 38381`，各自的 `bind_interface` 使用真实 IPv4 接口地址。保留 TCP。创建及加入 A/B 共享时启用 LAN，并关闭其他机制。不得以添加已知主机作为回退。

- 首先设 `lan_discovery_mode: 1`（IPv4 地址绑定时仅使用 IPv4 组播），双向核对真实文件、经过认证的 TCP 对端会话及无其他发现路径。若两端接口支持则在全新状态中重复 `lan_discovery_mode: 2`（仅 IPv4 广播）。记录实际地址族及观测到的目的地址（组播组或子网广播地址）。若网络或平台阻断此模式则标记失败或阻塞，不得因为其他模式有效而算通过。如获测试局域网授权，可用 `tcpdump -n -q -i LAB_INTERFACE 'udp port 38381'` 仅显示地址级数据包摘要以辅助确认隔离路径；不得采集原始抓包或载荷，也不要在非测试接口运行。
- 在新的纯 LAN 用例中，初次同步完成后让 Mac 睡眠，在 Linux 发布新文件，唤醒 Mac 时不重启守护进程；核对精确字节及对端重连。记录睡眠时长、系统是否恢复进程及收敛时间。
- 真正变更网络地址的用例应在启动**之前**改用网卡名作为 `bind_interface`（而非固定 IP），并仅在隔离网络且有对端专用防火墙规则时使用 `listening_address: "0.0.0.0"`；管理仍绑定回环地址。切换到另一个隔离子网或测试接入点，并确认两端在新网络上可达。要求不重启守护进程、不添加已知主机即可观察到新地址及新数据。记录实际使用的 IPv4/IPv6 路径；以名称绑定时不能仅依据 mode 声称某一地址族。若需重启才能恢复，应记录实时失败及独立的重启恢复结果，而非将后者视为实时恢复通过。

## 5. 安装并使用实际 DMG

使用干净的一次性 Mac 账户，App 本身无需安装 Rust/Python/Homebrew 工具链，账户无已有 Rustle 服务、状态或登录 LaunchAgent。保留隔离测试网络中的独立 Linux 对端。

1. 从发布页面下载候选 DMG 和对应校验文件，在下载目录执行 `shasum -a 256 -c ACTUAL_FILENAME.dmg.sha256`，用真实文件名替换占位符。在 Finder 打开 DMG、拖动 App 至 Applications、推出 DMG 并确认已安装，不能从挂载点直接运行。校验：

   ```sh
   APP="/Applications/Rustle Sync.app"
   codesign --verify --deep --strict --verbose=2 "$APP"
   file "$APP/Contents/MacOS/RustleSync" "$APP/Contents/MacOS/rustle-sync"
   "$APP/Contents/MacOS/rustle-sync" --version
   spctl --assess --type execute --verbose=2 "$APP"
   ```

   记录确切产物版本及 Gatekeeper 结果。有效的 ad-hoc 签名不能代替 Developer ID 或公证。正式签名发布验收（#85）需使用真正 Developer ID 签名/公证的产物，正常下载并保留 quarantine 属性，要求 Finder 正常首次启动且 Gatekeeper 接受；不得绕过或移除 quarantine。若产物仅有 ad-hoc 签名，将正式签名首次启动标记为阻塞；明确可信时可按项目[下载说明](../README.zh-CN.md)测试该产物，但不得更改全局安全设置。
2. 通过 Finder 启动，应只有一个菜单栏项和一个守护进程，Web UI 默认回环端口 8888；状态在 `~/Library/Application Support/Rustle Sync`，日志为 `~/Library/Logs/Rustle Sync/daemon.log`。检查 **Open Web UI**、**Status & Diagnostics**、**Shares**、**Open Storage Folder** 及 **View Daemon Log**。不能只依据状态文本，确认浏览器 URL 和管理响应来自预期守护进程。再次启动以验证没有重复进程，记录观察结果。
3. 创建测试共享前通过菜单打开状态目录，将生成的 `config.json` 配置为第 1 节相同的隔离 LAN JSON（替换共享父目录和本机地址），但改用空闲的非默认同步端口 39181、回环管理端口 19190。用内附 CLI 的 `serve --config ... --print-config` 校验，再选择 **Restart Daemon**。通过 **Open Web UI** 确认菜单准确打开 `http://127.0.0.1:19190/gui/` 且该 App 守护进程不再监听旧端口。在本机执行 `lsof -nP -iTCP:19190 -sTCP:LISTEN`，同样检查端口 39181；管理必须仍只在回环地址监听。
4. 使用已安装 App 的 Web UI 在测试目录创建 A/B 共享，Linux 用 App 的新同步端口加入。双向传输合成文件并比较哈希。测试全局 **Pause Sync / Resume Sync** 和 Shares 子菜单的 **Rescan**。暂停时由对端创建新文件，要求恢复前一直未收到，恢复后完成传输；确认 Web UI 暂停状态相符。如测试配置设置了管理认证，还需验证原生菜单控制不可用、正常认证的 Web UI 仍可使用；不得通过关闭认证使其通过。
5. 记录共享及文件，选择 **Restart Daemon**，核对登记、哈希及新传输；选择 **Quit Rustle Sync**，验证该 App 的守护进程及管理监听已停止、文件仍保留。再从 Finder 启动，要求身份、共享及准确哈希恢复，并可传输新文件。保持 Launch at Login 关闭（若测试该选项，退出前通过 App 菜单取消测试 LaunchAgent）。
6. 记录系统权限提示，只授予一次性文件和测试网络所需权限（Local Network、Files & Folders）。访问被拒绝时验证诊断和无破坏性传播，随后通过正常 macOS 设置恢复权限并验证恢复。不因基本测试而授予过宽权限或 Full Disk Access。
7. 在 App 声明最低支持的系统（[Info.plist.template](../packaging/macos/Info.plist.template) 的 `LSMinimumSystemVersion`，目前 macOS 11.0）及当前目标系统分别运行安装验收。构建参数或 macOS 15 CI 不能证明 11.0 成功首次启动。若最低版本的硬件/系统不可用，或依赖不支持，则标记阻塞/失败，并基于真实证据提出支持声明变更；不为了声称通过而修改目标版本。

## 6. 记录证据并清理

每种场景、后端、操作系统及方向单独记录，状态为 `PASS`（通过）、`FAIL`（失败）、`BLOCKED`（阻塞）或 `NOT RUN`（未运行）。私密测试记录包含 UTC 时间、提交/标签及产物哈希、耗时、预期与观测文件哈希、名称、权限/修改时间、发现方式及实际传输机制、重启/重新挂载表现及首个未满足的断言（脱敏）。不发布实际地址、密钥、邀请链接、Peer ID、卷 ID、本地账户名、原始日志或数据包载荷。保留最少脱敏证据和合成文件摘要。阻塞需记录原因及下一验证步骤，不能算通过。

| 场景 | Linux 后端 / 主机 / 文件系统 | Mac 后端 / OS 构建号 / 文件系统 | 方向 / 路径 | 预期与观测 | 状态 |
| --- | --- | --- | --- | --- | --- |
| A/B Python/Python | — | — | 双向 | 哈希、文件名、元数据、重启 | NOT RUN |
| A/B Python/Rust | — | — | 双向 | 同上 | NOT RUN |
| A/B Rust/Python | — | — | 双向 | 同上 | NOT RUN |
| A/B Rust/Rust | — | — | 双向 | 同上 | NOT RUN |
| 区分/不区分大小写（分行） | — | — | Linux → Mac | 独立文件或安全拒绝及恢复、仅大小写改名 | NOT RUN |
| 原生可移动盘/镜像（分行） | — | — | 拥有者 → 只读端 | 挂载丢失、重启、原目录恢复、新更新 | NOT RUN |
| 显式断开与重连 | — | — | 双向 | 保留数据、恢复传输 | NOT RUN |
| LAN 组播/广播（分行） | — | — | 双向 | 隔离发现、准确文件 | NOT RUN |
| 睡眠唤醒/网络变更（分行） | — | — | 双向 | 实时重连、新文件 | NOT RUN |
| DMG 安装/最低版本（分行） | — | — | 双向 | Gatekeeper、UI、端口、暂停恢复、重启、退出、哈希 | NOT RUN |

停止两端测试客户端，确认各自监听已停止，正常推出测试镜像/可移动介质；无需进一步诊断时才清除明确识别的一次性测试目录。持续隔离凭据与状态；不要复用测试共享或改变用户真实配置和系统安全设置。
