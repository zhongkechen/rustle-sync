# API 参考

[English](management-api.md) | 简体中文

本页属于[用户手册](user-manual.zh-CN.md)，介绍两种以程序方式自动化 Rustle Sync 的途径：
**正在运行的守护进程**的管理 HTTP API，以及用于单次对端操作的 Python [Client API](#python-api)。
二者都不是对端传输协议。请查阅所部署版本的文档。

## 选择自动化接口

| 接口 | 适用场景 | 认证信息 |
| --- | --- | --- |
| [管理 HTTP API](#管理-http-api) | 需要查看或修改正在运行的节点：状态、设置、共享、任务和诊断。Rust 与 Python 守护进程使用同一套 REST 接口。 | 该守护进程的管理认证（`webui.login` / 密码、`webui.api_key`，或 REST 令牌）。 |
| [Python API](#python-api) | Python 程序需要针对一个已知对端和一把共享密钥执行列举、拉取、续传、发布或删除，而不驱动本机守护进程。 | 对端地址、TCP 端口和共享密钥。这不是 HTTP 管理认证。 |
| [共用 CLI](../python/docs/cli.zh-CN.md) | 需要在 shell 中用任一可执行文件执行同样的一次性列举、拉取、续传、发布或删除。 | 与 Python Client 相同的对端地址和共享密钥。 |

下面的 HTTP 部分整理了支持的方法和常用字段，不保证所有响应字段或旧版动作均与其他 Sync
产品完全兼容。CLI 参数和列举格式见[命令行用法](../python/docs/cli.zh-CN.md)和
[CLI 命令参考](cli-reference.zh-CN.md)。

## 管理 HTTP API

本节介绍**正在运行的守护进程**的管理接口。两个实现使用同一个管理接口。

### 连接与认证

示例基础地址为 `http://127.0.0.1:8888/api/v2`。请使用实际管理地址和端口，
不要使用对端 TCP/uTP 端口。远程管理优先采用仅监听回环地址的管理接口加 SSH 隧道，
或者配置可信证书的 HTTPS 及认证。参见[部署指南](installation.zh-CN.md)。

- 若未配置认证信息，管理访问仅限回环地址。只要配置了任一种管理认证方式，即使从回环地址访问也需要认证。
- 如果配置了 `webui.login` 及其密码，使用 HTTP Basic 认证。下面的命令会交互式询问密码，
  而不是将其写进命令行。将 `admin` 替换为实际配置的用户名。

  ```sh
  curl -fsS --user admin http://127.0.0.1:8888/api/v2/client
  ```

- 若配置了 `webui.api_key`，通过 `X-Api-Key` 请求头提交。下面的示例交互式读取密钥，
  不会主动打印它，也不会把它放在 URL 或命令行参数中。
- `GET /token`（亦可使用 `POST /token`）签发独立的 30 分钟有效、不可续期的
  REST 令牌，使用 `Authorization: Bearer <token>`。签发时需要主认证信息。
  旧版 `/gui/token.html` 会话令牌与 cookie 绑定，不能用于 REST API。
- 不要允许 HTTPS 证书不匹配、跟随意外重定向，或将认证信息发往对端、Hub、
  共享链接地址。不同 Origin 的管理请求会被拒绝，这不是跨站浏览器 API。
  请保护 API 密钥、密码及签发的令牌。

下面是完整的 Python 标准库示例，仅从配置了 API 密钥的本地守护进程读取状态、
设置和共享数量，不打印对端 ID、密钥、路径名或完整响应内容。

```python
import getpass
import http.client
import json
import os

port = int(os.environ.get("RUSTLE_HTTP_PORT", "8888"))
api_key = getpass.getpass("Management API key: ")

def request(method, path, body=None):
    headers = {"Accept": "application/json", "X-Api-Key": api_key}
    payload = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(body).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=35)
    try:
        conn.request(method, "/api/v2" + path, body=payload, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        if response.status != 200:
            raise RuntimeError(f"Management request failed: HTTP {response.status}")
        envelope = json.loads(raw)
        if envelope.get("status") != 200:
            raise RuntimeError("Unexpected management response")
        return envelope["data"]
    finally:
        conn.close()

client = request("GET", "/client")
settings = request("GET", "/client/settings")
folders = request("GET", "/folders")
print("Version:", client["version"])
print("Paused:", client["paused"])
print("TCP peer port:", settings["listeningport"])
print("Active shares:", len(folders["folders"]))
```

如果管理端口与默认值不同，设置 `RUSTLE_HTTP_PORT`。使用 HTTPS 时，
改用 `http.client.HTTPSConnection`、配置中的 HTTPS 主机及端口，并使用验证证书的
SSL context（如果使用私有 CA，可采用
`ssl.create_default_context(cafile="/path/to/ca.pem")`）。不要禁用证书验证。
只读状态检查应与修改设置或文件的自动化操作分开。

### 请求与响应约定

以下表格中的路径均**相对于 /api/v2**。读取状态使用 `GET`；修改操作须使用所列方法，
在 `Content-Type: application/json` 请求中提交 JSON 对象及真正的 JSON 布尔值、
数字，查询参数需进行 URL 编码。请求体保持简短（为兼容两个实现，应小于 64 KiB）。
已有资源的 ID 应从列表或创建响应中获得，属于不透明的管理 ID；不要拿共享密钥、
本地路径或另一个资源的网络对端 ID 替代。

成功返回 HTTP 200，JSON 如 `{"status":200,"data":{...}}`。
资源对象在 `data` 内，不是外层响应。失败返回非成功 HTTP 状态，包含状态及错误说明。
先判断 HTTP 状态，再读取结果；修改后重新读取资源以确认后置条件。常见情况：

| HTTP 状态 | 常见含义 |
| --- | --- |
| 400 | 无效请求或前置条件不满足（例如未明确 force 就注册非空目录） |
| 401 | 缺少认证或认证错误；不要无限重试 |
| 403 | 禁止操作（例如修改只读共享或跨 Origin 请求） |
| 404 | 未知对象或路径 |
| 409 | 冲突，例如将归档版本恢复到被排除的位置 |
| 410 | 接收任务链接已过期 |
| 500 | 存储操作失败；查看诊断，勿盲目重试破坏性操作 |
| 501 | 文件夹断开接口不支持删除本地目录 |

不支持的方法可能按接口或实现返回 404 或 405。不要依赖完全相同的可读错误文本，
也不要依赖断开共享后的响应体完全相同。扫描或设置更新成功不代表远端已经收到文件。

### 节点与设置

| 方法与路径 | 用途及常用字段 |
| --- | --- |
| GET `/client` | 版本、对端身份、全局暂停及链接配置 |
| PATCH `/client` | `{"paused":true}` 或 false；全局暂停独立于单个共享暂停 |
| GET / PATCH `/client/settings` | 读取或修改支持的持久运行时设置；参见[运行时限速与每周计划](configuration-reference.zh-CN.md) |
| POST `/client/suggestedfolderpath` | 根据 `foldername` 在目录根范围中建议空闲路径；不创建共享 |
| POST `/client/shutdown` | 请求此守护进程正常停止，不可用于健康检查 |

设置中的 `listeningport` 是实际 TCP 对端端口，`udp_port` 是 uTP 端口
（未启用则为 0），`dht_port` 是启用时的 DHT 监听端口。放行管理端口不能让对端可达。
仅启动时生效的配置请通过[启动配置参考](configuration-reference.zh-CN.md)修改；
并非所有 JSON 配置都能实时更新。

Rust 实现还在现代 REST 接口提供 `GET/PATCH /client/schedule`。
此版本 Python 实现没有该路由。跨实现操作请使用 Web UI 的每周计划
（两个实现均支持其使用的旧版 `getscheduler` / `setscheduler` 动作）。
Python 返回 404 不代表其不支持计划功能。

### 普通与加密共享

| 方法与路径 | 用途及常用字段 |
| --- | --- |
| GET `/folders` | `folders` 及 `disconnectedfolders`；本地注册记录 |
| GET `/folders/activity` | 所有用户共享的活动列表 |
| POST `/folders` | 使用守护进程主机上绝对 `path` 创建/加入，支持可选 `name`、`secret` 或 `link`；新建可选择 `version:2`（A/B）或 `version:4`（G/H），省略则为 D/E/F |
| POST `/secret` | 生成共享密钥，不注册目录；保护返回的密钥 |
| GET `/folders/{id}`、`/folders/{id}/activity` | 单个共享详情或活动；详情可能包含密钥 |
| PATCH `/folders/{id}` | 修改支持的偏好/名称；`synclevel:1` 选择性同步、`2` 全量同步、`0` 断开 |
| GET / PATCH `/folders/{id}/prefs` | 读取/更新共享偏好，例如 `paused`、`searchlan`、`searchdht`、`usetracker`、`relay`、`placeholders` |
| GET / POST / PATCH `/folders/{id}/knownhosts` | 列表、添加 `{"host":"192.0.2.10","port":36481}`，或者以 `{"hosts":["192.0.2.10:36481"]}` 替换 |
| DELETE `/folders/{id}/knownhosts/{hostId}` | 使用返回的 ID 移除一个已知地址；DELETE 集合则移除全部 |
| GET `/folders/{id}/peers`、`/folders/{id}/peers/{peerId}` | 已发现/在线对端、观察到的传输方式及已知身份 |
| POST `/folders/{id}/link` | 创建共享链接，支持可选 `readonly`（默认 true）和 `hosts`；须配置落地页 URL |
| POST `/folders/{id}/rescan` | 请求扫描；遵守暂停及挂载安全限制 |
| GET `/folders/{id}/files`、`/folders/{id}/files/{fileId}` | 获取现存文件条目列表，或按 ID 获取一项 |
| PATCH `/folders/{id}/files/{fileId}` | 对选择性共享提交 `{"download":true}` 或 false，选择/清除本地副本 |
| GET `/folders/{id}/archive` | 查询归档版本，可指定相对 `path` |
| POST `/folders/{id}/archive/{versionId}/restore` | 在可写共享上恢复版本；可选 `replace`（默认 false） |
| DELETE `/folders/{id}` | 本地断开但保留文件；`fromalldevices=true` 从联动设备移除共享 |

第一次测试请使用新建的空目录。注册非空目录需要明确 `force:true`，
重新连接被替换的挂载目录必须独立核验，而不是复制 `.sync/ID`。
`POST /folders` 拒绝 `master:true` 或 M 密钥。F 密钥副本不提供明文访问，
也不支持选择性同步；参见[共享类型与离线恢复](rustle-sync-usage.zh-CN.md)。

**清除本地副本不等于删除。** `download:false` 只清除符合条件的本地副本。
若请求额外包含 `remove:true`，则明确发布签名删除，需要满足可写选择性共享的安全
前置条件；不要为了节省本地空间就添加该字段。归档恢复可能同步新版本，
若明确允许，还可能替换文件。操作前阅读[使用与安全指南](rustle-sync-usage.zh-CN.md)。

### 高级共享与联动设备

高级共享：
- `GET /advanced` 列出本地角色；`POST /advanced` 创建所有者共享，
  或用 `path` 和 `invite` 加入（可选所有者对端 `address`）。
- `GET /advanced/{id}` 获取角色；所有者可以通过
  `GET/POST /advanced/{id}/invites`、`DELETE /advanced/{id}/invites/{inviteId}`、
  `GET /advanced/{id}/requests` 和 `GET/POST /advanced/{id}/members` 管理成员。
  仅持有邀请不能获取文件。对返回的申请/成员 ID 执行 `approve`、
  `deny`、`role` 或 `revoke`；参见[高级共享请求字段](rustle-sync-usage.zh-CN.md)。

联动设备：
- `GET /master` 读取本地身份状态。`POST /master` 创建/加入 M 身份
  （支持可选已有 `secret`、`name`、`defaultsynclevel`、`known_hosts`）。
  请保护 M 密钥。
- `PATCH /master` 修改身份设置；`DELETE /master` 断开本地身份。
  `GET /master/devices` 列出设备，`PATCH /master/devices/{id}` 使用
  `name` 重命名设备。在从联动设备移除共享前，请阅读[移除联动共享](rustle-sync-usage.zh-CN.md)。

### 单次文件传输任务

| 方法与路径 | 用途及常用字段 |
| --- | --- |
| GET `/jobs` | 本地任务及默认接收路径 |
| POST `/jobs/send` | 创建发送任务；可选 `name`、`path` 或 `paths`、`ttl`（秒）、`version`（默认 4）、`known_hosts`、`commit` |
| POST `/jobs/parse` | 使用 `link` 解析链接，不启动接收任务 |
| POST `/jobs/receive` | 通过 `link` 接收，可选 `path` 及已知地址 |
| GET / DELETE `/jobs/{id}` | 查询任务状态或移除任务 |
| POST `/jobs/{id}/paths`、`/jobs/{id}/commit` | 添加路径到发送草稿并提交 |
| GET / POST `/jobs/{id}/link` | 获取已提交的发送任务共享链接 |
| PATCH `/jobs/{id}/ttl` | 修改发送任务有效期 |
| GET `/jobs/{id}/files` | 查询任务文件列表 |
| GET / PATCH `/jobs/{id}/prefs`、`/jobs/{id}/knownhosts` | 查询/更新任务的发现设置与已知地址 |

接收链接必须包含正数的文件数量。解析成功或对端在线都不能证明文件已接收。
检查接收方任务状态并核对文件内容。删除失败任务前先恢复仍需使用的暂存文件。
链接含有敏感访问能力，禁止写进日志。

### 诊断与其他参考

只读检查可使用 `GET /client/history`、`GET /events?after=0&timeout=25`、
`GET /notifications`、`GET /alerts`、`GET /client/session`、
`GET /debug/metrics`、`GET /debug/log.json` 和 `GET /client/preferences`。
后续事件轮询使用返回的 `next` 游标；如果被截断则重新读取历史。
客户端超时时间应大于所选的长轮询超时。

[诊断指南](rustle-sync-usage.zh-CN.md)说明过滤条件、确认警告、重置会话计数、
清理日志和重置偏好。这些修改操作会改变守护进程状态，不能用于健康检查。
同样需要认证。

更多未在表格列明的细节请参照[共享管理测试](../e2e/test_management.py)、
[HTTPS 测试](../e2e/test_management_tls.py)及实际实现
（[Python REST](../python/rustle_sync/http_api.py)、[Rust REST](../rust/src/daemon.rs)）。

## Python API

Python `Client` 使用共享密钥连接一个已知对端。它不使用 HTTP 管理认证，
也不会启动或配置本机守护进程。在原生 Windows 上导入 `Client` 目前会引发
`NotImplementedError`；该平台尚不支持同步。

```python
from pathlib import Path

from rustle_sync import Client

client = Client(
    "192.0.2.10",
    36481,
    Path("share-key").read_bytes(),
    peer_id_file="peer.id",
)
for entry in client.list_entries(include_deleted=True):
    print(entry.path, entry.entry_type, entry.state, entry.size)
client.pull("download", delete=False, cache=".pieces")
```

`Client` 还提供 `list_files()`、`resume()`、`publish()` 和 `delete()`。
同样的操作也可通过[共用 CLI](../python/docs/cli.zh-CN.md)执行。
请将密钥文件和持久对端 ID 放在共享目录之外。不要把读写密钥写入日志或 issue。

### 连接对端

```python
Client(
    address, port, key, *,
    peer_id=None, peer_id_file=None, docker_network=None,
)
```

- `address` 为 IPv4 或 IPv6 地址（`str` 或 `ipaddress` 对象）。IPv4 映射的 IPv6 地址会存为 IPv4。
- `port` 为对端 TCP 端口，范围 1 到 65535。这不是管理 HTTP 端口。
- `key` 为共享密钥，可以是 `bytes` 或 ASCII 文本；首尾空白会被去掉。普通共享使用 A/B 或 G/H，
  加密共享使用 D/E/F，设备关联使用 M。发布和删除需要可写的 A、D、G 或 M 密钥。
  F 密钥只存储密文，不能解密。
- `peer_id`（20 字节原始值）与 `peer_id_file` 最多指定其中一个。对端 ID 文件可以是 20 字节原始值或
  40 个十六进制字符；若路径不存在，会创建并保存新 ID。二者都未给出时，会为该 `Client` 生成新 ID。
- 若设置 `docker_network`，它必须是内部 Docker 网络名称。客户端随后通过该实验中继访问对端。
  直接 TCP 连接时不要设置。

公开导入为 `from rustle_sync import Client, RemoteFile, RemoteEntry`。每个方法都会自行建立连接。

### 列举文件与条目

| 方法 | 结果 |
| --- | --- |
| `list_files()` | 现存普通文件，类型为 `RemoteFile`（`path`、`size`、`pieces`、`available_pieces`），按路径排序 |
| `list_entries(*, include_deleted=False)` | 文件、目录、符号链接和扩展属性，类型为 `RemoteEntry`；可选包含删除记录 |

`RemoteEntry` 的字段为 `path`、`entry_type`、`state`、`size`、`pieces`、
`available_pieces`，以及可选的 `mtime`、`perm` 和 `link`。清单类型为 `1` 文件、`2` 目录、
`3` 符号链接、`5` 扩展属性；状态为 `1` 现存、`2` 已删除。使用 D 或 E 密钥时，列举会解密名称和元数据。
使用 F 密钥时，列举返回存储的密文路径。

### 拉取、续传、发布与删除

| 方法 | 用途 |
| --- | --- |
| `pull(output, *, delete=False, cache=None)` | 将一份快照下载到 `output`，返回已校验的文件数量。之后可复用 `cache`。仅当需要按远端删除记录移除本地条目时才传入 `delete=True`。 |
| `resume(name, output, cache, *, extra_peers=())` | 通过分片 `cache` 续传一个根路径或嵌套文件。`extra_peers` 为 `(address, port)` 备用对端序列。返回输出 `Path`。 |
| `publish(source, *, remote_path=None, replace=False)` | 发布普通文件、符号链接或目录树。`remote_path` 默认使用源名称。仅在需要覆盖已有条目时使用 `replace=True`。不能显式发布选择性同步占位文件；目录发布会省略它们。 |
| `delete(remote_path, *, recursive=False)` | 为现存远端文件或目录发布签名删除。删除非空目录需要 `recursive=True`。返回写入的墓碑数量。 |

对单个对端成功执行 `pull` 或 `publish`，并不能单独证明其他对端已有相同文件。
请在你关心的目标位置核对内容。未在上表列出的参数见[客户端源码](../python/rustle_sync/client.py)
和[命令行入口](../python/rustle_sync/__main__.py)。

报告问题前，请删除请求或响应示例中的私人路径、身份、IP 地址、密码、
API 认证信息、令牌及共享密钥/链接。不要上传真实状态数据库。
先按照[用两个本地节点验证同步](rustle-sync-usage.zh-CN.md#用两个本地节点验证同步)验证一个可丢弃的测试共享。

[返回文档目录](../README.zh-CN.md#更多详细文档)
