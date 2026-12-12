# 本地开发与测试

[English](development.md) | 简体中文

## 开发入口

在仓库根目录运行 `python3 -m pip install -e ./python` 可使用可编辑安装。

Web 界面共用资源统一在仓库根目录的 [`assets/`](../assets/) 中维护。Python 和 Rust 的源码目录都通过符号链接引用它，发布包则各自包含所需资源。在 Windows 上从源码开发时，请启用 Git 的符号链接支持。

| 功能 | 入口 |
| --- | --- |
| 目录清单、下载和续传 | [manifest.py](../python/rustle_sync/manifest.py)、[download.py](../python/rustle_sync/download.py)、[resume.py](../python/rustle_sync/resume.py) |
| 发布、落盘和本地过滤 | [publish.py](../python/rustle_sync/publish.py)、[filesystem.py](../python/rustle_sync/filesystem.py)、[ignore.py](../python/rustle_sync/ignore.py) |
| 守护进程、管理接口和界面 | [daemon.py](../python/rustle_sync/daemon.py)、[http_api.py](../python/rustle_sync/http_api.py)、[webui.py](../python/rustle_sync/webui.py) |
| 本地状态和索引 | [store.py](../python/rustle_sync/store.py)、[index.py](../python/rustle_sync/index.py) |

## 运行测试

从仓库根目录运行：

```sh
python3 -m unittest discover -s python/tests -v
```

Rust 实现测试可从仓库根目录运行 `cargo test --locked --manifest-path rust/Cargo.toml`。

Python 实现测试不需要第三方同步客户端；请留意结果中是否有平台相关用例被跳过。

## 运行黑盒兼容性测试

独立的[端到端测试套件](../e2e/README.md)通过公开接口驱动两个守护进程。可用同一实现做发布冒烟测试，也可配对 Python、Rust 或其他兼容实现。协议夹具和依赖实现内部状态的测试仍放在 `python/tests/`。

同一目录下的 HTTP 和本地文件合约测试通过公开接口验证认证、设置持久化、忽略规则与归档，不读取客户端内部数据库。

使用 `python3 -m unittest discover -s e2e -v` 运行整套端到端测试。单项选择和版本过滤见[端到端测试说明](../e2e/README.md)。

## 发布到 PyPI

首次上传前，为 `rustle-sync` 添加 [PyPI Pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)。填写所有者 `zhongkechen`、仓库 `rustle-sync`、工作流 `pypi.yml`、环境 `pypi`。如果项目已存在且由你管理，请在该 PyPI 项目设置中添加发布者。无需在 GitHub 保存 PyPI Token。建议先建立 GitHub 的 `pypi` 环境，若仓库套餐支持，可设置审批人。

在 **Actions → PyPI → Run workflow** 可手动构建和检查安装包，不会上传。正式发包时，基于要发布的提交创建稳定版 GitHub Release，标签须与 `python/pyproject.toml` 中的版本一致，例如 `v0.1.0`。全套测试及安装包检查通过后才会发布。预发布、普通推送和手动运行都不会上传到 PyPI。

[返回文档目录](../README.zh-CN.md#更多详细文档)
