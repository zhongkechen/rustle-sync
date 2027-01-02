# CLI 命令参考

[English](cli-reference.md) | 简体中文

本文属于[文档目录](../README.zh-CN.md#更多详细文档)。下列命令格式在 Rust 与 Python 0.6.1 程序中共用。Rust 还在顶层和 `cli` 下提供 `help` 子命令；`--help` 在两端均可用。具体场景参阅[安装](installation.zh-CN.md#选择安装方式)、[配置指南](configuration.zh-CN.md)、[启动配置参考](configuration-reference.zh-CN.md)和[一次性命令指南](../python/docs/cli.zh-CN.md)。
`cli` 下的选项应放在操作（如 `list`）之前，各操作选项放在相应操作之后。以下示例使用可丢弃测试数据和保留文档地址，而非真实生产数据。

```sh
rustle-sync --version
rustle-sync serve --help
rustle-sync cli resume --help
```

## 通用

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `-h, --help` | — | 显示所选命令或子命令帮助，不打开状态目录。 |
| `-V, --version` | — | 输出已安装程序版本并退出；放在顶层。 |

## 持续同步守护进程：serve

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--config FILE` | — | 读取启动 JSON/JSONC，见[配置指南](configuration.zh-CN.md)和[字段参考](configuration-reference.zh-CN.md)。 |
| `--storage DIR` | .rustle-sync | 持久状态卷，每目录仅一个运行节点；覆盖 JSON storage_path。 |
| `--listen HOST:PORT` | 0.0.0.0:0 | 对端 TCP 监听，0 自动选择端口；覆盖 JSON 地址及端口。 |
| `--http HOST:PORT, --webui.listen HOST:PORT` | 127.0.0.1:8888 | 管理 HTTP(S) 监听，不是对等监听；远程绑定需要凭据。官方容器镜像除外。 |
| `--interval SECONDS` | 600 | 周期扫描间隔（0.1–86400 秒）；覆盖 folder_rescan_interval。 |
| `--max-parallel-peers N` | 10 | 单个共享同时连接 1–16 个外连对端；覆盖 JSON。 |
| `--link-url URL, --link-domain URL` | — | HTTP(S) 共享链接落地页；link-domain 是旧别名；纯主机名使用 HTTPS 与 /link。 |
| `--dump-sample-config` | 关 | 输出带注释的 JSONC 示例并退出，不启动守护进程。 |
| `--print-config` | 关 | 校验并打印配置 JSON，而非实际设置；可能包含凭据。不打开状态目录。 |
| `--verbose` | 关 | 增加诊断；分享本地日志前请检查并去除凭据。 |

## 发现与中继：hub

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--tracker HOST:PORT` | 0.0.0.0:3000 | Tracker 监听。 |
| `--relay HOST:PORT` | 0.0.0.0:3001 | Relay 监听。 |
| `--conf HOST:PORT` | 127.0.0.1:8080 | HTTP 配置及落地页监听；公开链接应使用 TLS 反向代理。 |
| `--dht HOST:PORT` | — | 主动启用 UDP DHT bootstrap 监听；不会自动改变对端 DHT 设置。 |
| `--public-host HOST` | 由绑定决定 | 通告 IPv4 或主机名，不是监听地址；通配绑定默认通告回环地址。 |
| `--public-host6 HOST` | — | 额外通告 IPv6，作为 addr6 输出。 |
| `--refresh SECONDS` | 3600 | 请求的 sync.conf 刷新间隔（秒）。 |
| `--peer-ttl SECONDS` | 600 | Tracker 对端注册有效期（秒）。 |
| `--no-tracker` | 关 | 关闭 Tracker 监听。 |
| `--no-relay` | 关 | 关闭 Relay 监听。 |
| `--no-conf` | 关 | 关闭 HTTP，包括配置及落地页。 |
| `--link-path PATH` | /link | 额外落地页路径，必须是 HTTP 路径。 |
| `--no-link` | 关 | 关闭落地页，若 HTTP 启用则保留 /sync.conf。 |
| `--verbose` | 关 | 增加诊断详细程度。 |

## 一次性对端操作：cli

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--peer HOST:PORT` | 必填 | 对端同步地址，IPv4/主机名或 [IPv6]:port。 |
| `--key-file FILE` | 必填 | 保存授权共享密钥的文件；避免放在共享目录中，限制访问。 |
| `--peer-id-file FILE` | — | 持久化或复用 20 字节对端身份；保护并为该 CLI 身份独立使用。 |
| `--docker-network NAME` | — | 使用 Docker 内部网络执行 CLI 中继；普通非内部网络被拒绝；需要可用 Docker 和中继镜像。 |

## 读取签名清单：cli list

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--all` | 关 | 包括目录、符号链接、扩展属性及删除墓碑；默认只列活动的普通文件。 |

## 下载快照：cli pull

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `OUTPUT` | 必填 | 本地目标目录；先在可丢弃输出中测试。 |
| `--cache DIR` | — | 大文件的持久化已验证分片缓存，只在预期操作重试间复用。 |
| `--delete` | 关 | 将远端删除记录应用于本地输出；会删除匹配的文件和空目录；未明确需要时保留关闭。 |

## 续传单个文件：cli resume

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `NAME OUTPUT CACHE` | 必填 | 相对线协议路径、本地输出目录及持久化已验证分片缓存目录；重试时保留缓存。 |
| `--fallback-peer HOST:PORT` | — | 可重复指定，增加提供同一签名文件版本的后备来源。 |

## 发布文件或目录树：cli publish

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `SOURCE` | 必填 | 本地文件、受支持符号链接或目录；需要可写共享；受管理的占位符不会作为普通文件发布。 |
| `--remote-path PATH` | 源名称 | 可选共享相对路径；先使用测试路径而非有价值的已有数据。 |
| `--replace` | 关 | 明确允许替换已有活动文件/路径；否则 CLI 拒绝替换。 |

## 发布删除：cli delete

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `PATH` | 必填 | 共享中的相对路径。向对端发送签名删除，可传播至其他节点。 |
| `--recursive` | 关 | 非空目录必需；允许删除整棵目录树；先确认确切路径及备份。 |

## 导入已停止状态：migrate

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `SOURCE OUTPUT` | 必填 | 含 sync.dat 的已停止原状态目录及新的/空输出状态目录；保留一致的源快照。 |
| `--config FILE` | — | 可选原启动 JSON；导入器仅读取支持的设置。 |
| `--map OLD=NEW` | — | 将绝对源共享路径映射至副本新位置；可重复映射不同共享。 |
| `--dry-run` | 关 | 预览验证/报告但不保留新状态；实际导入前先检查报告。 |

## 恢复已停止的加密副本：decrypt

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--key-file FILE` | 必填 | 包含 D 或 E 恢复密钥的文件；F 密钥本身不能解密；仅在可信恢复主机保留密钥。 |
| `--public-key-file FILE` | — | E 密钥分离索引恢复使用的十六进制 Ed25519 签名公钥，该模式必填；须与共享匹配。 |
| `DATABASE ENCRYPTED_FOLDER OUTPUT` | 必填 | 本地状态目录、SQLite/主分离数据库或 .sync/Recovery；本地密文目录；新的/空输出目录。先在独立副本验证。 |

Windows 停止状态快照基础组件中的独立 SQLite 读取器支持普通的本地盘符绝对
Unicode 路径，包括空格、`#` 和 `%`。它拒绝 UNC、设备及 verbatim 路径、相对路径、
有歧义的路径名称、重解析点以及非空或非普通文件的恢复边车文件。读取器采用只读
immutable SQLite，不会阻止并发写入；仅可使用干净的停止状态快照。这并不表示
已支持原生 Windows `migrate` 或 `decrypt`：考虑别名的源和输出路径重叠检测、
映射路径和完整导入/解密验收仍由 #532 跟踪。

## 代表性操作方式

先准备目录，并仅在授权测试共享上使用实际密钥和地址。密钥文件放在共享目录之外，不要将真实密钥写入 shell 历史。

```sh
# 只读列出清单
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./test-read-key list --all
# 下载而不删除本地文件
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./test-read-key pull ./download --cache ./pieces
# 从一个或多个授权来源续传
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./test-read-key resume nested/demo.bin ./download ./pieces --fallback-peer 192.0.2.11:36481
# 发布至新路径，不覆盖
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./test-write-key publish ./demo.bin --remote-path test/demo.bin
# 先预览迁移，不写入新状态
rustle-sync migrate ./stopped-state ./new-state --dry-run
# 使用 D/E 密钥在可信主机离线恢复一致的停止状态副本
rustle-sync decrypt --key-file ./test-recovery-key ./state ./ciphertext ./restored
```

Hub 测试时在独立终端确认 HTTP 配置及落地页：

```sh
rustle-sync hub --tracker 127.0.0.1:3000 --relay 127.0.0.1:3001 --conf 127.0.0.1:8080 --link-path /shares/open
curl -fsS http://127.0.0.1:8080/sync.conf
curl -fsS http://127.0.0.1:8080/shares/open -o /dev/null
```

HTTP 配置响应不能证明实际 Tracker/Relay 传输。参见[Hub 部署](rustle-sync-hub.zh-CN.md)、[安装与部署](installation.zh-CN.md)、[离线恢复](../python/docs/cli.zh-CN.md#从加密副本离线恢复)及[迁移限制](../python/docs/cli.zh-CN.md#迁移已停止客户端的状态)。普通只读 CLI 不会授予写权限：发布/删除需要可写密钥。不要假定导入、恢复或复制的状态具有全局完整性或时效性，应与可信来源核对。

### 文本编码

JSON/JSONC 配置及文本密钥文件均采用严格的 UTF-8 编码。允许文件开头有一个
UTF-8 BOM，并接受 CRLF 和 LF 换行。UTF-16 或无效 UTF-8（包括 JSONC 注释中
的无效字节）会被拒绝。密钥本身仍为 ASCII；节点 ID 文件保持原有的原始字节或旧版十六进制格式。CLI 配置检查和列表输出使用无 BOM 的 UTF-8 及 LF 换行，包括重定向
到文件或管道时。PowerShell 7.4 及以上版本的原生命令标准输出重定向可保留这些
字节；旧版 shell 可能自行转码。目前原生 Windows 验证仅涵盖已安装 CLI 的配置
检查；Windows 尚不支持同步、守护进程启动或迁移。
