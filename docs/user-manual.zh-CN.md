# Rustle Sync 用户手册

[English](user-manual.md) | 简体中文

从这里查找安装、配置或使用 Rustle Sync 的指南。请使用所部署发布版对应的文档。

## 安装与部署

- [安装与部署](installation.zh-CN.md)：安装已发布版本、启动守护进程，并以服务或容器方式运行。
- [配置指南](configuration.zh-CN.md)：启动文件位置、JSONC 语法、优先级、凭据、校验及示例。
- [启动配置参考](configuration-reference.zh-CN.md)：各字段类型、全新状态默认值、别名及持久化设置。

## 使用已运行的节点

- [守护进程日常使用](rustle-sync-usage.zh-CN.md)：创建和加入共享、选择性下载、恢复文件并验证同步。
- [高级共享](rustle-sync-usage.zh-CN.md#高级共享)：邀请、审批和逐成员授权。
- [Hub 指南](rustle-sync-hub.zh-CN.md)：自建 Tracker、中继、DHT 引导和分享链接落地页。

## 自动化

- [CLI 命令参考](cli-reference.zh-CN.md)：共用的 `serve`、`hub` 和一次性命令参数。
- [命令行用法](../python/docs/cli.zh-CN.md)：一次性列举、拉取、续传、发布、删除、离线恢复与迁移。
- [管理 HTTP API 参考](management-api.zh-CN.md)：认证、REST 状态查询、配置、共享及传输自动化。
- [Python API](../python/docs/python-api.zh-CN.md)：在 Python 程序中使用 Rustle Sync。

## 安全

- [威胁模型](threat-model.zh-CN.md)：资产、信任边界、已发布的保护措施与已知限制。
- [安全策略](../SECURITY.zh-CN.md)：受支持的版本，以及如何私下报告漏洞。

## 开发

- [本地开发与测试](development.zh-CN.md)：开发环境、端到端测试和存储验证。
- [贡献指南](../CONTRIBUTING.zh-CN.md)：Rust 与 Python 的一致性要求、数据保护和验证方法。
- [架构决策记录](adr/README.zh-CN.md)：本地存储、传输协议、共享、认证与节点发现等设计文档。

[返回文档目录](../README.zh-CN.md#更多详细文档)
