# Python API

English | [简体中文](python-api.zh-CN.md)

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

`Client` also provides `list_files()`, `resume()`, `publish()`, and `delete()`. For parameters, see the [client source](../rustle_sync/client.py) and [command-line entry point](../rustle_sync/__main__.py).

[Back to the documentation index](../../README.md#more-documentation)
