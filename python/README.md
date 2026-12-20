# Rustle Sync for Python

Rustle Sync is a peer-to-peer file synchronization client and daemon. The Python implementation includes a Web UI, management HTTP API, one-shot CLI, and a self-hosted discovery and relay Hub.

Build or install from this directory with Python 3.10 or later. For direct incoming A/B TLS-PSK interoperability, use Python 3.13+ with `ssl.HAS_PSK`; older interpreters retain existing SRP and advanced certificate TLS support.

```sh
python3 -m pip install .
rustle-sync --help
```

- [Command-line guide](https://github.com/zhongkechen/rustle-sync/blob/master/python/docs/cli.md)
- [Python API](https://github.com/zhongkechen/rustle-sync/blob/master/python/docs/python-api.md)
- [Daemon deployment](https://github.com/zhongkechen/rustle-sync/blob/master/docs/rustle-sync-daemon.md)
- [Development and tests](https://github.com/zhongkechen/rustle-sync/blob/master/docs/development.md)

Licensed under MPL-2.0.
