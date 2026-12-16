# 部署守护进程

[English](rustle-sync-daemon.md) | 简体中文

在 Linux 上，从仓库根目录运行 `python3 -m pip install ./python` 安装 Python 守护进程。原生构建步骤见 [Rust 守护进程指南](../rust/README.md)。为每个节点指定单独的状态目录。

```sh
rustle-sync serve --storage "$PWD/.rustle-sync" --listen 127.0.0.1:36481 --http 127.0.0.1:8888
```

`--listen` 是对端同步地址。示例只允许本机连接；跨主机同步时改为你控制的网卡地址。`--http` 是管理接口和 Web UI 地址，默认是 `127.0.0.1:8888`。打开 `http://127.0.0.1:8888/gui/` 可以管理共享、查看对端和恢复历史版本。管理接口建议保持回环监听，不直接暴露到公网。重启时复用 `--storage`，并确保状态目录仅服务账户可读写。

对于可写共享，守护进程会记录配置路径实际对应的目录。若磁盘卸载，或同一路径下出现了另一个目录，守护进程会停止扫描该共享，不会传播删除。恢复原挂载后可继续同步。如果是有意将数据迁移到新目录或文件系统，请先确认文件完整，再断开共享并重新连接到新目录。

## 启动配置

使用 `rustle-sync serve --config /path/to/config.json` 加载 JSON。以下路径为占位符，请换成你有权访问的目录：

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

若需要非回环监听，须配置管理认证。可配置 `webui.login` 与密码，或为 REST 使用 `webui.api_key`；跨主机管理应使用 TLS 或受控隧道。不要将真实凭据提交到仓库。

管理请求的应用层处理有并发上限。在 Linux 上，Rust 管理接口接受的连接会继承监听套接字的写入超时。macOS 不继承此超时，但仍有应用层并发上限。套接字读取和 TLS 握手不受应用层并发上限约束。需要远程管理时，请使用受信网络或配置了限流的反向代理。

## 选择对端连接方式

- **同一网络：** 一端创建共享，另一端用密钥加入。可保留局域网发现，或在「已知对端」中填写可达的 IP 和同步端口。不要把 Web UI 的端口填成同步端口。
- **跨网络：** 只要一端可达，就可以添加已知地址直连。否则可用[自托管 Hub](rustle-sync-hub.zh-CN.md)提供发现和中继。Tracker 和中继需要主动启用，普通同步不依赖 Hub。
- **远程管理：** 让 Web UI 保持回环监听。从工作站运行 `ssh -N -L 8888:127.0.0.1:8888 user@node.example.com`，再访问本机的 `http://127.0.0.1:8888/gui/`。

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

节点运行后，请看[日常使用指南](rustle-sync-usage.zh-CN.md)，从创建共享、用密钥加入到双节点验证。需要自建发现、中继或链接落地页时，另看 [Hub 指南](rustle-sync-hub.zh-CN.md)。

[返回文档目录](../README.zh-CN.md#更多详细文档)
