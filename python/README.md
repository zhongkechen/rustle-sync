# Rustle Sync for Python

Rustle Sync is a peer-to-peer file synchronization client and daemon. The Python implementation includes a Web UI, management HTTP API, one-shot CLI, and a self-hosted discovery and relay Hub.

Install the released package on Linux or Apple Silicon macOS with Python 3.13 or later (direct incoming A/B TLS-PSK interoperability requires an OpenSSL build with `ssl.HAS_PSK` enabled):

```sh
python3 -m pip install rustle-sync
rustle-sync --version
```

Or build from a repository checkout in the `python/` directory with `python3 -m pip install .`.

- [Command-line guide](https://github.com/zhongkechen/rustle-sync/blob/master/python/docs/cli.md)
- [Python API](https://github.com/zhongkechen/rustle-sync/blob/master/docs/management-api.md#python-api)
- [Daemon deployment](https://github.com/zhongkechen/rustle-sync/blob/master/docs/rustle-sync-daemon.md)
- [Development and tests](https://github.com/zhongkechen/rustle-sync/blob/master/docs/development.md)

Licensed under MPL-2.0.
