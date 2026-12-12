# Local development and testing

English | [简体中文](development.zh-CN.md)

## Set up a checkout

Run `python3 -m pip install -e ./python` from the repository root to install in editable mode.

Edit shared Web UI assets in the repository-root [`assets/`](../assets/) directory. Both implementations link to it from their source trees and bundle the assets in their distributions. For development on Windows, clone with Git symlink support enabled.

| Area | Source |
| --- | --- |
| Manifests, downloads, and resuming transfers | [manifest.py](../python/rustle_sync/manifest.py), [download.py](../python/rustle_sync/download.py), [resume.py](../python/rustle_sync/resume.py) |
| Publishing, writing files, and local filtering | [publish.py](../python/rustle_sync/publish.py), [filesystem.py](../python/rustle_sync/filesystem.py), [ignore.py](../python/rustle_sync/ignore.py) |
| Daemon, management API, and web interface | [daemon.py](../python/rustle_sync/daemon.py), [http_api.py](../python/rustle_sync/http_api.py), [webui.py](../python/rustle_sync/webui.py) |
| Local state and indexes | [store.py](../python/rustle_sync/store.py), [index.py](../python/rustle_sync/index.py) |

## Run the tests

From the repository root:

```sh
python3 -m unittest discover -s python/tests -v
```

Run the Rust implementation tests with `cargo test --locked --manifest-path rust/Cargo.toml`.

The Python tests don't require a third-party sync client. Check the results for platform-specific tests that were skipped.

## Run black-box compatibility tests

The separate [end-to-end suite](../e2e/README.md) checks two daemon processes through public interfaces. Use it for Python ↔ Python, Python ↔ Rust, or any compatible pair; keep protocol fixtures and implementation-specific checks in `python/tests/`.

Run all E2E tests with `python3 -m unittest discover -s e2e -v`. See the [E2E guide](../e2e/README.md) for individual tests and version profiles.

## Publish to PyPI

Before the first upload, add a [PyPI pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) for `rustle-sync`. Use owner `zhongkechen`, repository `rustle-sync`, workflow `pypi.yml`, and environment `pypi`. If the PyPI project already exists and you manage it, add the publisher in the project's settings instead. No PyPI token is stored in GitHub. Set up the GitHub `pypi` environment and add a reviewer if your repository plan supports it.

Use **Actions → PyPI → Run workflow** to build and check packages without uploading. To publish, create a stable GitHub Release at the intended commit, with a tag matching the package version in `python/pyproject.toml` (for example, `v0.1.0`). The workflow publishes only after the full test suite and distribution checks pass. A prerelease, an ordinary push, or a manual workflow run won't upload to PyPI.

[Back to the documentation index](../README.md#more-documentation)
