# 架构决策记录（ADR）

[English](README.md) | 简体中文

本页面汇总 Rustle Sync 的全部架构决策记录（ADR）。除非文档另有说明，每篇 ADR 均同时适用于 Rust 和 Python 实现。标记为**草案**或**提议**的 ADR 描述规划中的设计，除文中明确注明已落地的基础部分外，均尚未实现。

| ADR | 状态 | 摘要 |
| --- | --- | --- |
| [ADR 0001](0001-local-storage-format.zh-CN.md) | 草案（SQLite v1 基础布局已发布） | Python 与 Rust 共用的本地存储格式 v1。本地加密和密钥保护尚在规划中，当前数据卷和备份可能包含可直接读取的密钥。 |
| [ADR 0002](0002-hybrid-post-quantum-transport.zh-CN.md) | 提议 | 为同步连接引入后量子混合密钥交换（`TLS 1.3` 与 `X25519MLKEM768`）及进程传输安全策略。 |
| [ADR 0003](0003-encrypted-shares-and-ciphertext-replicas.zh-CN.md) | 提议 | 新加密共享格式（`v5`），区分读写、只读与纯密文副本三种密钥，采用独立密钥派生和后量子组合签名。 |
| [ADR 0004](0004-snapshot-replay-and-rollback-protection.zh-CN.md) | 提议 | 通过签名快照父节点引用与持久化检查点防止旧快照及删除记录被重放或回滚。 |
| [ADR 0005](0005-post-quantum-advanced-sharing.zh-CN.md) | 提议 | 后量子安全的高级共享（`advanced-pq`），提供独立设备签名、可撤销授权以及从旧高级共享显式迁移的流程。 |
| [ADR 0006](0006-web-ui-form-login.zh-CN.md) | 提议 | 为 Web UI 默认提供登录表单，保留可选的 HTTP Basic Auth 弹窗和现有管理 API 客户端的认证方式。 |
| [ADR 0007](0007-dht-peer-discovery.zh-CN.md) | 已实现 | 按文件夹启用的 BEP 5 DHT 对端发现、隐私取舍及排除其他路径的独立验证方法。 |
| [ADR 0008](0008-quic-direct-transport.zh-CN.md) | 提议 | 在 TCP 和 uTP 之外新增基于 UDP 的可选 QUIC v1 对端直连传输。 |
| [ADR 0009](0009-legacy-readonly-egress-for-pq-shares.zh-CN.md) | 提议 | 为后量子共享提供可选的、仅限本节点的单向旧协议只读出口（`G/H`、`A/B`、`D/E/F`），并支持现有旧协议读写共享在单节点原地升级为后量子共享的同时保持对原只读订阅者的兼容。 |
