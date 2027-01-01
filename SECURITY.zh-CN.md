# 安全策略

[English](SECURITY.md) | 简体中文

本策略适用于公开仓库 [zhongkechen/rustle-sync](https://github.com/zhongkechen/rustle-sync)：本项目的 Rust 与 Python 实现、管理 Web UI 与 API、自托管 Hub，以及已发布的软件包和容器镜像。

当前版本保护什么、不保护什么，以及架构决策记录中仍属规划的设计，见[威胁模型](docs/threat-model.zh-CN.md)。

## 受支持的版本

请使用当前**稳定版**。当前稳定版本线为 **v0.6.1 及之后的稳定版**。

| 版本 | 是否支持 |
| --- | --- |
| 最新稳定版（`v0.6.1` 及之后） | 是 |
| 更早的稳定版，包括 `v0.6.0` | 否。请升级到当前稳定版。 |
| 预发布版与 alpha（`v0.5.0-alpha.*` 以及之后的 `*-alpha*` / `*-beta*` / `*-rc*` 标签） | 否 |
| 来自 `master` 的开发构建或未发布软件包 | 否 |

`v0.6.0` 曾错误发布 Linux `arm64` 的 Rust 容器镜像：`linux/arm64` 上的 `ghcr.io/zhongkechen/rustle-sync-rust:v0.6.0` 实际包含的是 Python 实现。请改用 `v0.6.1` 或之后的版本。详见 [v0.6.0](https://github.com/zhongkechen/rustle-sync/releases/tag/v0.6.0) 与 [v0.6.1](https://github.com/zhongkechen/rustle-sync/releases/tag/v0.6.1) 发布说明。

Windows 原生同步目前还不是受支持的部署目标。

## 私下报告漏洞

**请勿通过公开的 GitHub Issue、Pull Request 或讨论报告疑似漏洞。** 公开报告可能在修复发布前危及用户。

首选渠道：本仓库的 [GitHub 私下漏洞报告](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)（Security Advisories）。在 GitHub 打开仓库的 **Security** 页，若出现 **Report a vulnerability** 按钮，请使用该入口。

本项目不公布安全联系邮箱。若私下报告尚未启用，需要仓库所有者在仓库安全设置中打开该功能。在此之前，请勿通过公开 Issue 发送密钥或利用细节。

## 报告应包含的内容

请提供足以让维护者复现和评估的信息：

- 受影响组件（Rust 守护进程、Python 守护进程、Hub、Web UI、管理 API、CLI、打包或容器镜像）
- 受影响的版本或提交，以及安装方式
- 操作系统与架构
- 问题描述、预期行为与安全影响
- 仅使用**可丢弃测试数据**的复现步骤
- 该问题是否已经公开

**发送前请去掉密钥和可识别材料。** 请删除或涂黑：

- 共享密钥（读写、只读、F、M 以及高级共享邀请）
- 密码、密码哈希、API 密钥和会话令牌
- 完整的共享链接和一次性传输链接
- 对端 ID、设备身份，以及理解问题所不必需的私有主机地址
- 真实用户文件、状态数据库和原始数据包捕获

按 [CONTRIBUTING.zh-CN.md](CONTRIBUTING.zh-CN.md) 的要求，日志、Issue 和提交中不得包含真实密钥、密码、令牌或完整分享链接。

## 响应流程

维护者会审阅私下报告，确认是否属于受理范围，并为受支持的版本准备修复。修复就绪后，会通过 GitHub Security Advisory 协调披露，并在适当时发布修补版本。

本策略不承诺固定的响应时限。请为调查、修复和协调发布预留时间。

若报告不在受理范围内，维护者可以关闭报告，或请你改用公开 Issue 报告非安全缺陷。

## 受理范围

### 受理

涉及本项目自身代码或已发布产物的报告属于受理范围，例如：

- 管理 Web UI 或 API 的认证或授权绕过
- 只读或 F 密钥对端能够发布、解密，或以其他方式超出其角色
- 共享密钥、密码或完整分享链接被默认发送给落地页服务器，或被写入日志
- Hub 存储用户文件内容，或 Tracker/中继缺陷在没有共享密钥的情况下暴露文件明文
- 本项目已发布构建中的容器、软件包或发布产物完整性问题
- 守护进程、Hub 或内置 Web UI 中，攻击者在尚未持有受害者密钥或管理凭据时即可触发的内存安全或注入问题

### 不受理

以下情况不在本策略受理范围内：

- **第三方 Resilio Sync 产品本身**，包括其专有客户端、厂商 Tracker/中继服务，以及仅存在于该产品中的漏洞。Rustle Sync 是独立项目，与 Resilio Sync 的发行方无关联，也未获其背书。
- 操作系统、容器运行时、反向代理或与 Rustle Sync 一并运行的其他软件中的漏洞
- 攻击者已经持有共享密钥、管理密码、API 密钥，或已能不受限制地访问节点状态卷或文件，且产品文档已将这种持有视为相应能力的问题
- 仅消耗你主动暴露的 Hub 或守护进程资源、且不破坏机密性或完整性的拒绝服务，除非报告表明存在实际放大或认证绕过
- 社会工程、物理接触，或已在同一本地用户或管理员身份下运行的恶意软件
- 针对不受支持版本、预发布版或开发构建的报告，除非同一问题也存在于受支持的稳定版
- 文档已标明为规划中且尚未实现的能力缺失（例如本地存储加密、混合后量子传输、新的加密共享格式，以及带签名的快照回滚保护）

[威胁模型](docs/threat-model.zh-CN.md)已经写明不受保护的事项，本身不构成漏洞。若实现未能落实当前版本声称提供的保护，则属于受理范围。

## 相关文档

- [威胁模型](docs/threat-model.zh-CN.md)
- [用户手册](docs/user-manual.zh-CN.md)
- [安装与部署](docs/installation.zh-CN.md)
- [配置指南](docs/configuration.zh-CN.md)
- [Hub 指南](docs/rustle-sync-hub.zh-CN.md)
