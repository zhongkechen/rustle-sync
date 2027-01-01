# Python API

[English](python-api.md) | 简体中文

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

`Client` 还提供 `list_files()`、`resume()`、`publish()` 和 `delete()`。参数见 [客户端源码](../rustle_sync/client.py) 和 [命令行入口](../rustle_sync/__main__.py)。

[返回文档目录](../../README.zh-CN.md#更多详细文档)
